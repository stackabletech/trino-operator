//! Per-file builders for Trino `.properties` files.
//!
//! Each `<file>.rs` module produces the rendered key/value pairs for one
//! Trino config file. The shared config-file writer serializes the map to the
//! Java-properties on-wire format.

pub mod access_control_properties;
pub mod config_properties;
pub mod event_listener_properties;
pub mod exchange_manager_properties;
pub mod log_properties;
pub mod logging;
pub mod node_properties;
pub mod product_logging;
pub mod security_properties;
pub mod spooling_manager_properties;

/// The names of the Trino `.properties` files assembled into the rolegroup ConfigMap.
#[derive(Clone, Copy, Debug, strum::Display)]
pub enum ConfigFileName {
    #[strum(serialize = "config.properties")]
    Config,
    #[strum(serialize = "node.properties")]
    Node,
    #[strum(serialize = "log.properties")]
    Log,
    #[strum(serialize = "security.properties")]
    Security,
    #[strum(serialize = "access-control.properties")]
    AccessControl,
    #[strum(serialize = "exchange-manager.properties")]
    ExchangeManager,
    #[strum(serialize = "spooling-manager.properties")]
    SpoolingManager,
    #[strum(serialize = "event-listener.properties")]
    EventListener,
}

#[cfg(test)]
pub(crate) mod test_support {
    use stackable_operator::cli::OperatorEnvironmentOptions;

    use crate::{
        controller::{ValidatedCluster, dereference::DereferencedObjects},
        crd::{authentication::ResolvedAuthenticationClassRef, v1alpha1},
    };

    /// Dereferenced objects with no external resources resolved.
    pub fn empty_derefs() -> DereferencedObjects {
        DereferencedObjects {
            resolved_authentication_classes: Vec::new(),
            catalog_definitions: Vec::new(),
            catalogs: Vec::new(),
            trino_opa_config: None,
            resolved_fte_config: None,
            resolved_client_protocol_config: None,
            resolved_lineage_config: None,
        }
    }

    pub fn validated_cluster_from_yaml(yaml: &str) -> ValidatedCluster {
        validated_cluster_from_yaml_with_derefs(yaml, empty_derefs())
    }

    /// Like [`validated_cluster_from_yaml`], but injects already-resolved AuthenticationClasses so
    /// tests can exercise authentication-dependent branches.
    pub fn validated_cluster_from_yaml_with_auth(
        yaml: &str,
        resolved_authentication_classes: Vec<ResolvedAuthenticationClassRef>,
    ) -> ValidatedCluster {
        let mut derefs = empty_derefs();
        derefs.resolved_authentication_classes = resolved_authentication_classes;
        validated_cluster_from_yaml_with_derefs(yaml, derefs)
    }

    /// Validates `yaml` against the given (test-supplied) dereferenced objects, letting tests
    /// exercise branches that depend on resolved inputs (e.g. fault-tolerant execution).
    pub fn validated_cluster_from_yaml_with_derefs(
        yaml: &str,
        derefs: DereferencedObjects,
    ) -> ValidatedCluster {
        let trino: v1alpha1::TrinoCluster = yaml_serde::from_str(yaml).expect("invalid test YAML");
        let operator_env = OperatorEnvironmentOptions {
            operator_namespace: "stackable-operators".to_string(),
            operator_service_name: "trino-operator".to_string(),
            image_repository: "oci.example.org".to_string(),
        };
        crate::controller::validate::validate(&trino, &derefs, &operator_env)
            .expect("validate should succeed for the test fixture")
    }

    /// A resolved `static` (file) AuthenticationClass, enough to make
    /// [`ValidatedClusterConfig::authentication_enabled`](crate::controller::ValidatedClusterConfig)
    /// return `true`.
    pub fn file_auth_class(name: &str) -> ResolvedAuthenticationClassRef {
        let yaml = format!(
            r#"
            metadata:
              name: {name}
            spec:
              provider:
                static:
                  userCredentialsSecret:
                    name: {name}
            "#
        );
        let authentication_class = stackable_operator::utils::yaml_from_str_singleton_map(&yaml)
            .expect("invalid test AuthenticationClass");
        ResolvedAuthenticationClassRef {
            authentication_class,
            client_auth_options: None,
        }
    }

    /// Minimal cluster YAML with both roles defined, parameterised on the parts the tests vary:
    ///
    /// * `tls_secret_class`: the server and internal TLS SecretClass (`null` disables TLS).
    /// * `coordinator_event_listener_overrides`: the `event-listener.properties` config overrides
    ///   of the coordinator's `default` role group, as a YAML flow mapping (`{}` for none).
    pub fn minimal_yaml(
        tls_secret_class: &str,
        coordinator_event_listener_overrides: &str,
    ) -> String {
        format!(
            r#"
            apiVersion: trino.stackable.tech/v1alpha1
            kind: TrinoCluster
            metadata:
              name: simple-trino
              namespace: default
              uid: "e6ac237d-a6d4-43a1-8135-f36506110912"
            spec:
              image:
                productVersion: "481"
              clusterConfig:
                catalogLabelSelector: {{}}
                tls:
                  serverSecretClass: {tls_secret_class}
                  internalSecretClass: {tls_secret_class}
              coordinators:
                roleGroups:
                  default:
                    replicas: 1
                    configOverrides:
                      event-listener.properties: {coordinator_event_listener_overrides}
              workers:
                roleGroups:
                  default:
                    replicas: 1
            "#
        )
    }

    /// A cluster with the given server and internal TLS SecretClasses (`null` disables either) and
    /// the given `config.properties` overrides of the worker role, as a YAML flow mapping (`{}` for
    /// none).
    pub fn tls_yaml(
        server_secret_class: &str,
        internal_secret_class: &str,
        worker_config_overrides: &str,
    ) -> String {
        format!(
            r#"
            apiVersion: trino.stackable.tech/v1alpha1
            kind: TrinoCluster
            metadata:
              name: simple-trino
              namespace: default
              uid: "e6ac237d-a6d4-43a1-8135-f36506110912"
            spec:
              image:
                productVersion: "481"
              clusterConfig:
                catalogLabelSelector: {{}}
                tls:
                  serverSecretClass: {server_secret_class}
                  internalSecretClass: {internal_secret_class}
              coordinators:
                roleGroups:
                  default:
                    replicas: 1
              workers:
                configOverrides:
                  config.properties: {worker_config_overrides}
                roleGroups:
                  default:
                    replicas: 1
            "#
        )
    }

    pub const MINIMAL_TRINO_YAML: &str = r#"
        apiVersion: trino.stackable.tech/v1alpha1
        kind: TrinoCluster
        metadata:
          name: simple-trino
          namespace: default
          uid: "e6ac237d-a6d4-43a1-8135-f36506110912"
        spec:
          image:
            productVersion: "481"
          clusterConfig:
            catalogLabelSelector: {}
          coordinators:
            roleGroups:
              default:
                replicas: 1
          workers:
            roleGroups:
              default:
                replicas: 1
        "#;
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use stackable_operator::v2::config_file_writer::to_java_properties_string;

    fn render(pairs: &[(&str, &str)]) -> String {
        let props: BTreeMap<String, String> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect();
        to_java_properties_string(props.iter())
            .expect("rendering the test properties should succeed")
    }

    /// The escape behaviours pinned by the kuttl smoke snapshot
    /// (`tests/templates/kuttl/smoke/14-assert.yaml.j2`).
    #[test]
    fn kuttl_pinned_escapes_are_stable() {
        assert_eq!(
            render(&[(
                "internal-communication.shared-secret",
                "${ENV:INTERNAL_SECRET}"
            )]),
            "internal-communication.shared-secret=${ENV\\:INTERNAL_SECRET}\n"
        );
        assert_eq!(
            render(&[("discovery.uri", "https://trino-coordinator.svc:8443")]),
            "discovery.uri=https\\://trino-coordinator.svc\\:8443\n"
        );
    }

    #[test]
    fn keys_are_sorted_alphabetically() {
        assert_eq!(render(&[("b", "2"), ("a", "1")]), "a=1\nb=2\n");
    }

    #[test]
    fn empty_map_renders_empty_string() {
        assert_eq!(render(&[]), "");
    }
}
