//! Ensures that `Pod`s are configured and running for each [`v1alpha1::TrinoCluster`].
//!
//! This is the controller driver: it runs the
//! `dereference -> validate -> build -> apply -> update_status` pipeline. The validated cluster
//! type and the individual steps live under the [`crate::controller`] module tree; this file is
//! kept next to `main.rs` for consistency with the other Stackable operators.

use std::{str::FromStr, sync::Arc};

use const_format::concatcp;
use snafu::{ResultExt, Snafu};
use stackable_operator::{
    cli::OperatorEnvironmentOptions,
    cluster_resources::ClusterResourceApplyStrategy,
    constant,
    kube::{
        Resource,
        core::{DeserializeGuard, error_boundary},
        runtime::controller::Action,
    },
    logging::controller::ReconcilerError,
    shared::time::Duration,
    v2::types::operator::{ControllerName, OperatorName, ProductName},
};
use strum::{EnumDiscriminants, IntoStaticStr};

use crate::{
    controller::{
        Applied, KubernetesResources,
        apply::{self, Applier, ensure_random_secrets},
        build, dereference,
        update_status::{self, update_status, update_status_after_error},
        validate,
    },
    crd::{APP_NAME, v1alpha1},
};

pub struct Ctx {
    pub client: stackable_operator::client::Client,
    pub operator_environment: OperatorEnvironmentOptions,
}

pub const TRINO_OPERATOR_NAME: &str = "trino.stackable.tech";
pub const TRINO_CONTROLLER_NAME: &str = "trinocluster";
pub const FULL_CONTROLLER_NAME: &str = concatcp!(TRINO_CONTROLLER_NAME, '.', TRINO_OPERATOR_NAME);

constant!(pub(crate) PRODUCT_NAME: ProductName = APP_NAME);
constant!(pub(crate) OPERATOR_NAME: OperatorName = TRINO_OPERATOR_NAME);
constant!(pub(crate) CONTROLLER_NAME: ControllerName = TRINO_CONTROLLER_NAME);

pub(crate) const CONTAINER_IMAGE_BASE_NAME: &str = "trino";

#[derive(Snafu, Debug, EnumDiscriminants)]
#[strum_discriminants(derive(IntoStaticStr))]
pub enum Error {
    #[snafu(display("failed to build the Kubernetes resources"))]
    BuildResources { source: build::Error },

    #[snafu(display("failed to ensure the shared random Secrets exist"))]
    EnsureSecrets { source: apply::Error },

    #[snafu(display("failed to apply the Kubernetes resources"))]
    ApplyResources { source: apply::Error },

    #[snafu(display("failed to update the cluster status"))]
    UpdateStatus { source: update_status::Error },

    #[snafu(display("invalid TrinoCluster object"))]
    InvalidTrinoCluster {
        source: error_boundary::InvalidObject,
    },

    #[snafu(display("failed to dereference resources"))]
    Dereference { source: dereference::Error },

    #[snafu(display("failed to validate cluster"))]
    ValidateCluster { source: validate::Error },
}

type Result<T, E = Error> = std::result::Result<T, E>;

impl ReconcilerError for Error {
    fn category(&self) -> &'static str {
        ErrorDiscriminants::from(self).into()
    }
}

pub async fn reconcile_trino(
    trino: Arc<DeserializeGuard<v1alpha1::TrinoCluster>>,
    ctx: Arc<Ctx>,
) -> Result<Action> {
    tracing::info!("Starting reconcile");

    if trino.meta().deletion_timestamp.is_some() {
        return Ok(Action::await_change());
    }

    let trino = trino
        .0
        .as_ref()
        .map_err(error_boundary::InvalidObject::clone)
        .context(InvalidTrinoClusterSnafu)?;

    let client = &ctx.client;

    // The steps which can fail are run in a block, so that `?` leaves only the block and the
    // status is still updated afterwards.
    let result: Result<KubernetesResources<Applied>> = async {
        // dereference (client required)
        let dereferenced_objects = dereference::dereference(client, trino)
            .await
            .context(DereferenceSnafu)?;

        // validate (no client required)
        let validated_cluster =
            validate::validate(trino, &dereferenced_objects, &ctx.operator_environment)
                .context(ValidateClusterSnafu)?;
        tracing::debug!(
            trino.name = %validated_cluster.name,
            trino.namespace = %validated_cluster.namespace,
            trino.uid = %validated_cluster.uid,
            "Validated TrinoCluster"
        );

        // build (no client required)
        let resources = build::build(&validated_cluster, &client.kubernetes_cluster_info)
            .context(BuildResourcesSnafu)?;

        // apply (client required)
        ensure_random_secrets(client, &validated_cluster)
            .await
            .context(EnsureSecretsSnafu)?;

        Applier::new(
            client,
            &validated_cluster,
            ClusterResourceApplyStrategy::from(&trino.spec.cluster_operation),
            &trino.spec.object_overrides,
        )
        .apply(resources)
        .await
        .context(ApplyResourcesSnafu)
    }
    .await;

    let applied = match result {
        Ok(applied) => applied,
        Err(error) => {
            // update status (client required)
            if let Err(status_error) = update_status_after_error(client, trino, &error).await {
                // The reconciliation error is the cause, so a status error is only logged.
                tracing::warn!(
                    error = &status_error as &dyn std::error::Error,
                    "Failed to update the status after a failed reconciliation"
                );
            }
            return Err(error);
        }
    };

    // update status (client required)
    update_status(client, trino, applied)
        .await
        .context(UpdateStatusSnafu)?;

    Ok(Action::await_change())
}

pub fn error_policy(
    _obj: Arc<DeserializeGuard<v1alpha1::TrinoCluster>>,
    error: &Error,
    _ctx: Arc<Ctx>,
) -> Action {
    match error {
        Error::InvalidTrinoCluster { .. } => Action::await_change(),
        _ => Action::requeue(*Duration::from_secs(5)),
    }
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;

    use stackable_operator::{
        cli::OperatorEnvironmentOptions,
        client::Client,
        commons::networking::DomainName,
        k8s_openapi::api::core::v1::ConfigMap,
        kube::{Client as KubeClient, Config},
        utils::cluster_info::KubernetesClusterInfo,
        v2::builder::pod::container::EnvVarName,
    };

    use super::*;
    use crate::{
        authorization::opa::TrinoOpaConfig,
        config::{
            client_protocol::ResolvedClientProtocolConfig,
            fault_tolerant_execution::ResolvedFaultTolerantExecutionConfig,
        },
        controller::{RoleGroupName, dereference::DereferencedObjects},
        crd::{ENV_SPOOLING_SECRET, TrinoRole, v1alpha1},
    };

    #[test]
    fn test_constants() {
        // Test that dereferencing the constants does not panic.
        let _ = *PRODUCT_NAME;
        let _ = *OPERATOR_NAME;
        let _ = *CONTROLLER_NAME;
    }

    async fn build_config_map(trino_yaml: &str) -> ConfigMap {
        let mut trino: v1alpha1::TrinoCluster =
            stackable_operator::utils::yaml_from_str_singleton_map(trino_yaml)
                .expect("invalid test input");
        trino.metadata.namespace = Some("default".to_owned());
        trino.metadata.uid = Some("e6ac237d-a6d4-43a1-8135-f36506110912".to_owned());

        let cluster_info = KubernetesClusterInfo {
            cluster_domain: DomainName::try_from("cluster.local").unwrap(),
        };

        let namespace = trino.metadata.namespace.clone().unwrap();
        let resolved_fte_config = match &trino.spec.cluster_config.fault_tolerant_execution {
            Some(fte) => Some(
                ResolvedFaultTolerantExecutionConfig::from_config(fte, None, &namespace)
                    .await
                    .unwrap(),
            ),
            None => None,
        };
        let resolved_client_protocol_config = match &trino.spec.cluster_config.client_protocol {
            Some(cp) => Some(
                ResolvedClientProtocolConfig::from_config(cp, None, &namespace)
                    .await
                    .unwrap(),
            ),
            None => None,
        };
        // Build a `TrinoOpaConfig` literal directly instead of resolving it from cluster config,
        // so that `test_access_control_overrides` does not need a Kubernetes client and
        // `test_config_overrides` still observes an `access-control.properties` entry in the
        // rendered ConfigMap.
        let trino_opa_config = Some(TrinoOpaConfig {
            non_batched_connection_string:
                "http://simple-opa.default.svc.cluster.local:8081/v1/data/my-product/allow"
                    .to_string(),
            batched_connection_string:
                "http://simple-opa.default.svc.cluster.local:8081/v1/data/my-product/batch"
                    .to_string(),
            row_filters_connection_string: Some(
                "http://simple-opa.default.svc.cluster.local:8081/v1/data/my-product/rowFilters"
                    .to_string(),
            ),
            batched_column_masking_connection_string: Some(
                "http://simple-opa.default.svc.cluster.local:8081/v1/data/my-product/batchColumnMasks"
                    .to_string(),
            ),
            allow_permission_management_operations: true,
            tls_secret_class: None,
        });

        let derefs = DereferencedObjects {
            resolved_authentication_classes: Vec::new(),
            catalog_definitions: Vec::new(),
            catalogs: Vec::new(),
            trino_opa_config,
            resolved_fte_config,
            resolved_client_protocol_config,
            resolved_lineage_config: None,
        };

        let operator_env = OperatorEnvironmentOptions {
            operator_namespace: "stackable-operators".to_string(),
            operator_service_name: "trino-operator".to_string(),
            image_repository: "oci.example.org".to_string(),
        };

        let validated_cluster =
            validate::validate(&trino, &derefs, &operator_env).expect("validate should succeed");

        let trino_role = TrinoRole::Coordinator;
        let role_group_name = RoleGroupName::from_str("default").expect("valid role group name");

        build::resource::config_map::build_rolegroup_config_map(
            &validated_cluster,
            &trino_role,
            &role_group_name,
            &cluster_info,
        )
        .expect("build_rolegroup_config_map should succeed")
    }

    #[tokio::test]
    async fn test_config_overrides() {
        let trino_yaml = r#"
        apiVersion: trino.stackable.tech/v1alpha1
        kind: TrinoCluster
        metadata:
          name: simple-trino
        spec:
          image:
            productVersion: "481"
          clusterConfig:
            catalogLabelSelector:
              matchLabels:
                trino: simple-trino
          coordinators:
            configOverrides:
              config.properties:
                foo: bar
                level: role
                hello-from-role: "true"
                internal-communication.https.keystore.path: /my/custom/internal-truststore.p12
            roleGroups:
              default:
                configOverrides:
                  config.properties:
                    foo: bar
                    level: role-group
                    hello-from-role-group: "true"
                    http-server.https.truststore.path: /my/custom/truststore.p12
                replicas: 1
          workers:
            roleGroups:
              default:
                replicas: 1
        "#;
        let cm = build_config_map(trino_yaml).await.data.unwrap();
        let config = cm.get("config.properties").unwrap();
        assert!(config.contains("foo=bar"));
        assert!(config.contains("level=role-group"));
        assert!(config.contains("hello-from-role=true"));
        assert!(config.contains("hello-from-role-group=true"));
        assert!(config.contains("http-server.https.enabled=true"));
        assert!(
            config.contains("http-server.https.keystore.path=/stackable/server_tls/keystore.p12")
        );
        assert!(config.contains(
            "internal-communication.https.keystore.path=/my/custom/internal-truststore.p12"
        ));
        // Overwritten by configOverrides from role (does work)
        assert!(config.contains("http-server.https.truststore.path=/my/custom/truststore.p12"));

        assert!(cm.contains_key("jvm.config"));
        assert!(cm.contains_key("security.properties"));
        assert!(cm.contains_key("node.properties"));
        assert!(cm.contains_key("log.properties"));
        assert!(cm.contains_key("access-control.properties"));
    }

    #[tokio::test]
    async fn test_client_protocol_config_overrides() {
        let trino_yaml = r#"
        apiVersion: trino.stackable.tech/v1alpha1
        kind: TrinoCluster
        metadata:
          name: simple-trino
        spec:
          image:
            productVersion: "481"
          clusterConfig:
            catalogLabelSelector:
              matchLabels:
                trino: simple-trino
            clientProtocol:
              spooling:
                location: s3://my-bucket/spooling
                filesystem:
                  s3:
                    connection:
                      reference: test-s3-connection
          coordinators:
            configOverrides:
              config.properties:
                foo: bar
              spooling-manager.properties:
                fs.location: s3a://role-level
            roleGroups:
              default:
                replicas: 1
                configOverrides:
                  spooling-manager.properties:
                    fs.location: s3a://role-group-level
          workers:
            roleGroups:
              default:
                replicas: 1
        "#;

        let cm = build_config_map(trino_yaml).await.data.unwrap();
        let config = cm.get("config.properties").unwrap();
        assert!(config.contains("protocol.spooling.enabled=true"));
        assert!(config.contains(&format!(
            "protocol.spooling.shared-secret-key=${{ENV\\:{env_spooling_secret}}}",
            env_spooling_secret = ENV_SPOOLING_SECRET.as_ref()
        )));
        assert!(config.contains("foo=bar"));

        let config = cm.get("spooling-manager.properties").unwrap();
        assert!(config.contains("fs.location=s3a\\://role-group-level"));
        assert!(config.contains("spooling-manager.name=filesystem"));
    }

    #[tokio::test]
    async fn test_access_control_overrides() {
        let trino_yaml = r#"
        apiVersion: trino.stackable.tech/v1alpha1
        kind: TrinoCluster
        metadata:
          name: trino
        spec:
          image:
            productVersion: "481"
          clusterConfig:
            catalogLabelSelector:
              matchLabels:
                trino: simple-trino
            authorization:
              opa:
                configMapName: simple-opa
                package: my-product
          coordinators:
            configOverrides:
              access-control.properties:
                hello-from-role: "true" # only defined here at role level
                foo.bar: "false" # overridden by role group below
                opa.allow-permission-management-operations: "false" # override value from config
            roleGroups:
              default:
                configOverrides:
                  access-control.properties:
                    hello-from-role-group: "true" # only defined here at group level
                    foo.bar: "true" # overrides role value
                    opa.policy.batched-uri: "http://simple-opa.default.svc.cluster.local:8081/v1/data/my-product/batch-new" # override value from config
                    opa.policy.batch-column-masking-uri: "http://simple-opa.default.svc.cluster.local:8081/v1/data/my-product/batchColumnMasks-new" # override value from config
                replicas: 1
          workers:
            roleGroups:
              default:
                replicas: 1
        "#;

        let cm = build_config_map(trino_yaml).await.data.unwrap();
        let access_control_config = cm.get("access-control.properties").unwrap();

        assert!(access_control_config.contains("access-control.name=opa"));
        assert!(access_control_config.contains("hello-from-role=true"));
        assert!(access_control_config.contains("hello-from-role-group=true"));
        assert!(access_control_config.contains("foo.bar=true"));
        assert!(access_control_config.contains("opa.allow-permission-management-operations=false"));
        assert!(access_control_config.contains(r#"opa.policy.batched-uri=http\://simple-opa.default.svc.cluster.local\:8081/v1/data/my-product/batch-new"#));
        assert!(access_control_config.contains(r#"opa.policy.batch-column-masking-uri=http\://simple-opa.default.svc.cluster.local\:8081/v1/data/my-product/batchColumnMasks-new"#));
        assert!(access_control_config.contains(r#"opa.policy.row-filters-uri=http\://simple-opa.default.svc.cluster.local\:8081/v1/data/my-product/rowFilters"#));
        assert!(access_control_config.contains(r#"opa.policy.uri=http\://simple-opa.default.svc.cluster.local\:8081/v1/data/my-product/allow"#));
    }

    #[test]
    fn test_env_overrides() {
        let trino_yaml = r#"
        apiVersion: trino.stackable.tech/v1alpha1
        kind: TrinoCluster
        metadata:
          name: trino
          namespace: default
          uid: "e6ac237d-a6d4-43a1-8135-f36506110912"
        spec:
          image:
            productVersion: "481"
          clusterConfig:
            catalogLabelSelector:
              matchLabels:
                trino: simple-trino
          coordinators:
            envOverrides:
              COMMON_VAR: role-value # overridden by role group below
              ROLE_VAR: role-value   # only defined here at role level
            roleGroups:
              default:
                envOverrides:
                  COMMON_VAR: group-value # overrides role value
                  GROUP_VAR: group-value # only defined here at group level
                replicas: 1
          workers:
            roleGroups:
              default:
                replicas: 1
        "#;
        let trino: v1alpha1::TrinoCluster =
            stackable_operator::utils::yaml_from_str_singleton_map(trino_yaml).unwrap();

        let derefs = DereferencedObjects {
            resolved_authentication_classes: Vec::new(),
            catalog_definitions: Vec::new(),
            catalogs: Vec::new(),
            trino_opa_config: None,
            resolved_fte_config: None,
            resolved_client_protocol_config: None,
            resolved_lineage_config: None,
        };
        let operator_env = OperatorEnvironmentOptions {
            operator_namespace: "stackable-operators".to_string(),
            operator_service_name: "trino-operator".to_string(),
            image_repository: "oci.example.org".to_string(),
        };
        let validated_cluster =
            validate::validate(&trino, &derefs, &operator_env).expect("validate should succeed");

        let env = &validated_cluster
            .coordinator_role_group_configs
            .values()
            .next()
            .unwrap()
            .env_overrides;
        let value = |name: &str| {
            env.get(&EnvVarName::from_str_unsafe(name))
                .and_then(|env_var| env_var.value.clone())
        };
        assert_eq!(value("COMMON_VAR").as_deref(), Some("group-value"));
        assert_eq!(value("GROUP_VAR").as_deref(), Some("group-value"));
        assert_eq!(value("ROLE_VAR").as_deref(), Some("role-value"));
    }

    /// The client points at a closed port, so any API call would fail the reconciliation: an `Ok`
    /// proves that a cluster being deleted returns before the reconciler touches the Kubernetes
    /// API, and because the spec is invalid, before the [`DeserializeGuard`] is unwrapped.
    #[test]
    fn reconcile_exits_early_for_deleted_cluster() {
        let trino = yaml_serde::from_str(
            r#"
apiVersion: trino.stackable.tech/v1alpha1
kind: TrinoCluster
metadata:
  name: trino
  namespace: default
  deletionTimestamp: "2026-08-14T12:00:00Z"
spec: {}
"#,
        )
        .expect("YAML parses; the invalid spec is captured inside the DeserializeGuard");

        let action = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("current-thread tokio runtime")
            .block_on(async {
                let ctx = Arc::new(Ctx {
                    client: Client::new(
                        KubeClient::try_from(Config::new(
                            "http://127.0.0.1:1".parse().expect("valid static URI"),
                        ))
                        .expect("client from static config"),
                        None,
                        "default".to_owned(),
                        KubernetesClusterInfo {
                            cluster_domain: DomainName::from_str("cluster.local")
                                .expect("valid cluster domain"),
                        },
                    ),
                    operator_environment: OperatorEnvironmentOptions {
                        operator_namespace: "stackable-operators".to_owned(),
                        operator_service_name: "trino-operator".to_owned(),
                        image_repository: "oci.stackable.tech/sdp".to_owned(),
                    },
                });

                reconcile_trino(Arc::new(trino), ctx).await
            })
            .expect("a deleted cluster reconciles without any API call");

        assert_eq!(action, Action::await_change());
    }
}
