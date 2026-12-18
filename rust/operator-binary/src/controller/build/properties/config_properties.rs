//! Builder for `config.properties`. The main Trino server config.

use std::{collections::BTreeMap, ops::Div};

use snafu::Snafu;
use stackable_operator::{memory::BinaryMultiple, utils::cluster_info::KubernetesClusterInfo};

use crate::{
    controller::{
        TrinoRoleGroupConfig, ValidatedCluster,
        build::properties::{ConfigFileName, event_listener_properties},
    },
    crd::{
        Container, ENV_INTERNAL_SECRET, HTTP_PORT, HTTPS_PORT, MAX_TRINO_LOG_FILES_SIZE,
        RW_CONFIG_DIR_NAME, STACKABLE_INTERNAL_TLS_DIR, STACKABLE_LOG_DIR,
        STACKABLE_SERVER_TLS_DIR, STACKABLE_TLS_STORE_PASSWORD, TrinoRole,
        discovery::{TrinoDiscovery, TrinoDiscoveryProtocol},
    },
};

const NODE_SCHEDULER_INCLUDE_COORDINATOR: &str = "node-scheduler.include-coordinator";
const HTTP_SERVER_LOG_ENABLED: &str = "http-server.log.enabled";

// config.properties
const COORDINATOR: &str = "coordinator";
const DISCOVERY_URI: &str = "discovery.uri";
// Registers event listener config files. Trino does not load `event-listener.properties` from
// `--etc-dir`; the file must be listed here explicitly (see trinodb/trino `EventListenerManager`).
const EVENT_LISTENER_CONFIG_FILES: &str = "event-listener.config-files";
const HTTP_SERVER_HTTP_PORT: &str = "http-server.http.port";
// Turns the plaintext HTTP connector on 8080 off. Trino enables it by default.
const HTTP_SERVER_HTTP_ENABLED: &str = "http-server.http.enabled";
const QUERY_MAX_MEMORY: &str = "query.max-memory";
const QUERY_MAX_MEMORY_PER_NODE: &str = "query.max-memory-per-node";
// - server tls
const HTTP_SERVER_HTTPS_PORT: &str = "http-server.https.port";
const HTTP_SERVER_HTTPS_ENABLED: &str = "http-server.https.enabled";
const HTTP_SERVER_HTTPS_KEYSTORE_KEY: &str = "http-server.https.keystore.key";
const HTTP_SERVER_KEYSTORE_PATH: &str = "http-server.https.keystore.path";
const HTTP_SERVER_HTTPS_TRUSTSTORE_KEY: &str = "http-server.https.truststore.key";
const HTTP_SERVER_TRUSTSTORE_PATH: &str = "http-server.https.truststore.path";
const HTTP_SERVER_AUTHENTICATION_ALLOW_INSECURE_OVER_HTTP: &str =
    "http-server.authentication.allow-insecure-over-http";
// - internal tls
const INTERNAL_COMMUNICATION_SHARED_SECRET: &str = "internal-communication.shared-secret";
// Makes every node announce its `https://` URI, so that tasks and exchanges between the nodes go
// over TLS. Without it, nodes announce `http://` and only the discovery traffic is encrypted.
const INTERNAL_COMMUNICATION_HTTPS_REQUIRED: &str = "internal-communication.https.required";
const INTERNAL_COMMUNICATION_HTTPS_KEYSTORE_PATH: &str =
    "internal-communication.https.keystore.path";
const INTERNAL_COMMUNICATION_HTTPS_KEYSTORE_KEY: &str = "internal-communication.https.keystore.key";
const INTERNAL_COMMUNICATION_HTTPS_TRUSTSTORE_PATH: &str =
    "internal-communication.https.truststore.path";
const INTERNAL_COMMUNICATION_HTTPS_TRUSTSTORE_KEY: &str =
    "internal-communication.https.truststore.key";
const NODE_INTERNAL_ADDRESS_SOURCE: &str = "node.internal-address-source";
const NODE_INTERNAL_ADDRESS_SOURCE_FQDN: &str = "FQDN";
// Logging
const LOG_FORMAT: &str = "log.format";
const LOG_PATH: &str = "log.path";
const LOG_COMPRESSION: &str = "log.compression";
const LOG_MAX_SIZE: &str = "log.max-size";
const LOG_MAX_TOTAL_SIZE: &str = "log.max-total-size";

// Default values for `config.properties`.
const DEFAULT_QUERY_MAX_MEMORY: &str = "50GB";
const DEFAULT_NODE_SCHEDULER_INCLUDE_COORDINATOR: &str = "false";

const LOG_FILE_COUNT: u32 = 2;

// TLS keystore/truststore file names (PKCS#12).
const KEYSTORE_P12: &str = "keystore.p12";
const TRUSTSTORE_P12: &str = "truststore.p12";

#[derive(Debug, Snafu)]
pub enum Error {
    #[snafu(display(
        "Trino requires client TLS to be enabled if any authentication method is enabled"
    ))]
    AuthenticationRequiresTls,
}

/// Build the `config.properties` key/value pairs.
pub fn build(
    cluster: &ValidatedCluster,
    role: TrinoRole,
    rg: &TrinoRoleGroupConfig,
    cluster_info: &KubernetesClusterInfo,
) -> Result<BTreeMap<String, String>, Error> {
    let mut props = BTreeMap::new();

    // ---- 1. Hardcoded defaults (lowest precedence) ----
    props.insert(
        QUERY_MAX_MEMORY.to_string(),
        DEFAULT_QUERY_MAX_MEMORY.to_string(),
    );
    if role == TrinoRole::Coordinator {
        props.insert(
            NODE_SCHEDULER_INCLUDE_COORDINATOR.to_string(),
            DEFAULT_NODE_SCHEDULER_INCLUDE_COORDINATOR.to_string(),
        );
    }

    // ---- 2. Operator-injected automatic values ----
    props.insert(
        COORDINATOR.to_string(),
        (role == TrinoRole::Coordinator).to_string(),
    );

    // Register the event listener. The `event-listener.properties` file itself is built by
    // `event_listener_properties` and lands in the read-write config dir; without this
    // registration Trino would never load it.
    if !event_listener_properties::build(cluster, role.clone(), rg).is_empty() {
        props.insert(
            EVENT_LISTENER_CONFIG_FILES.to_string(),
            format!(
                "{RW_CONFIG_DIR_NAME}/{event_listener}",
                event_listener = ConfigFileName::EventListener
            ),
        );
    }

    // Trino's own JSON logging output.
    props.insert(LOG_FORMAT.to_string(), "json".to_string());
    props.insert(
        LOG_PATH.to_string(),
        format!(
            "{STACKABLE_LOG_DIR}/{container}/server.airlift.json",
            container = Container::Trino.name()
        ),
    );
    props.insert(LOG_COMPRESSION.to_string(), "none".to_string());
    props.insert(
        LOG_MAX_SIZE.to_string(),
        format!(
            // Trino uses the unit "MB" for MiB.
            "{}MB",
            MAX_TRINO_LOG_FILES_SIZE
                .scale_to(BinaryMultiple::Mebi)
                .div(LOG_FILE_COUNT as f32)
                .ceil()
                .value,
        ),
    );
    props.insert(
        LOG_MAX_TOTAL_SIZE.to_string(),
        format!(
            "{}MB",
            MAX_TRINO_LOG_FILES_SIZE
                .scale_to(BinaryMultiple::Mebi)
                .ceil()
                .value,
        ),
    );
    props.insert(HTTP_SERVER_LOG_ENABLED.to_string(), "false".to_string());
    props.insert(
        INTERNAL_COMMUNICATION_SHARED_SECRET.to_string(),
        format!("${{ENV:{env_var}}}", env_var = ENV_INTERNAL_SECRET.as_ref()),
    );

    // TLS gating, including the authentication-requires-TLS check.
    let server_tls_enabled = cluster.server_tls_enabled();
    let internal_tls_enabled = cluster.internal_tls_enabled();
    if cluster.cluster_config.authentication_enabled() && !server_tls_enabled {
        return Err(Error::AuthenticationRequiresTls);
    }
    if server_tls_enabled || internal_tls_enabled {
        props.insert(HTTP_SERVER_HTTPS_ENABLED.to_string(), "true".to_string());
        props.insert(HTTP_SERVER_HTTPS_PORT.to_string(), HTTPS_PORT.to_string());
        let tls_store_dir = if server_tls_enabled {
            STACKABLE_SERVER_TLS_DIR
        } else {
            // allow insecure communication via the http port
            props.insert(
                HTTP_SERVER_AUTHENTICATION_ALLOW_INSECURE_OVER_HTTP.to_string(),
                "true".to_string(),
            );
            props.insert(HTTP_SERVER_HTTP_PORT.to_string(), HTTP_PORT.to_string());
            STACKABLE_INTERNAL_TLS_DIR
        };
        props.insert(
            HTTP_SERVER_KEYSTORE_PATH.to_string(),
            format!("{tls_store_dir}/{KEYSTORE_P12}"),
        );
        props.insert(
            HTTP_SERVER_HTTPS_KEYSTORE_KEY.to_string(),
            STACKABLE_TLS_STORE_PASSWORD.to_string(),
        );
        props.insert(
            HTTP_SERVER_TRUSTSTORE_PATH.to_string(),
            format!("{tls_store_dir}/{TRUSTSTORE_P12}"),
        );
        props.insert(
            HTTP_SERVER_HTTPS_TRUSTSTORE_KEY.to_string(),
            STACKABLE_TLS_STORE_PASSWORD.to_string(),
        );
    }
    // With server and internal TLS, clients, probes, the preStop hook and coordinator-worker
    // traffic all use HTTPS, so nothing needs plaintext HTTP on 8080. Left on, Trino would serve it
    // on every Pod, although the port is neither declared nor offered on the Listener.
    if server_tls_enabled && internal_tls_enabled {
        props.insert(HTTP_SERVER_HTTP_ENABLED.to_string(), "false".to_string());
    }
    if internal_tls_enabled {
        props.insert(
            INTERNAL_COMMUNICATION_HTTPS_REQUIRED.to_string(),
            "true".to_string(),
        );
        props.insert(
            INTERNAL_COMMUNICATION_HTTPS_KEYSTORE_PATH.to_string(),
            format!("{STACKABLE_INTERNAL_TLS_DIR}/{KEYSTORE_P12}"),
        );
        props.insert(
            INTERNAL_COMMUNICATION_HTTPS_KEYSTORE_KEY.to_string(),
            STACKABLE_TLS_STORE_PASSWORD.to_string(),
        );
        props.insert(
            INTERNAL_COMMUNICATION_HTTPS_TRUSTSTORE_PATH.to_string(),
            format!("{STACKABLE_INTERNAL_TLS_DIR}/{TRUSTSTORE_P12}"),
        );
        props.insert(
            INTERNAL_COMMUNICATION_HTTPS_TRUSTSTORE_KEY.to_string(),
            STACKABLE_TLS_STORE_PASSWORD.to_string(),
        );
        props.insert(
            NODE_INTERNAL_ADDRESS_SOURCE.to_string(),
            NODE_INTERNAL_ADDRESS_SOURCE_FQDN.to_string(),
        );
    }

    // Authentication properties (only contributes when authentication is enabled).
    props.extend(
        cluster
            .cluster_config
            .authentication
            .config_properties(&role),
    );

    // Discovery URI.
    if let Some(coordinator_ref) = cluster.cluster_config.coordinator_pod_refs.first() {
        let protocol = if internal_tls_enabled {
            TrinoDiscoveryProtocol::Https
        } else {
            TrinoDiscoveryProtocol::Http
        };
        let discovery = TrinoDiscovery::new(coordinator_ref, protocol);
        props.insert(
            DISCOVERY_URI.to_string(),
            discovery.discovery_uri(cluster_info),
        );
    }

    // Graceful shutdown.
    props.extend(
        crate::controller::build::graceful_shutdown::graceful_shutdown_config_properties(
            cluster, role,
        ),
    );

    // Fault-tolerant execution.
    if let Some(fte) = &cluster.cluster_config.fault_tolerant_execution {
        props.extend(fte.config_properties.clone());
    }
    // Client spooling protocol.
    if let Some(spooling) = &cluster.cluster_config.client_protocol {
        props.extend(spooling.config_properties.clone());
    }

    // ---- 3. merged_config CRD-spec values ----
    if let Some(qmm) = &rg.config.query_max_memory {
        props.insert(QUERY_MAX_MEMORY.to_string(), qmm.clone());
    }
    if let Some(qmmpn) = &rg.config.query_max_memory_per_node {
        props.insert(QUERY_MAX_MEMORY_PER_NODE.to_string(), qmmpn.clone());
    }

    // ---- 4. User overrides (highest precedence) ----
    props.extend(rg.config_overrides.config_properties.clone());

    Ok(props)
}

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::*;
    use crate::{
        config::lineage::ResolvedLineageConfig,
        controller::build::properties::test_support::{
            MINIMAL_TRINO_YAML, empty_derefs, file_auth_class, minimal_yaml, tls_yaml,
            validated_cluster_from_yaml, validated_cluster_from_yaml_with_auth,
            validated_cluster_from_yaml_with_derefs,
        },
    };

    const SERVER_TLS_ONLY_YAML: &str = r#"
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
            tls:
              internalSecretClass: null
          coordinators:
            roleGroups:
              default:
                replicas: 1
          workers:
            roleGroups:
              default:
                replicas: 1
        "#;

    const INTERNAL_TLS_ONLY_YAML: &str = r#"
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
            tls:
              serverSecretClass: null
          coordinators:
            roleGroups:
              default:
                replicas: 1
          workers:
            roleGroups:
              default:
                replicas: 1
        "#;

    fn cluster_info() -> stackable_operator::utils::cluster_info::KubernetesClusterInfo {
        stackable_operator::utils::cluster_info::KubernetesClusterInfo {
            cluster_domain: stackable_operator::commons::networking::DomainName::try_from(
                "cluster.local",
            )
            .expect("the cluster domain is valid"),
        }
    }

    fn rg(cluster: &ValidatedCluster, role: &TrinoRole) -> TrinoRoleGroupConfig {
        cluster
            .role_group_configs(role)
            .values()
            .next()
            .expect("the fixture defines a role group")
            .clone()
    }

    #[test]
    fn default_renders_includes_coordinator_default_and_query_max_memory_default() {
        let cluster = validated_cluster_from_yaml(MINIMAL_TRINO_YAML);
        let rg = cluster
            .coordinator_role_group_configs
            .values()
            .next()
            .expect("the role group config is valid")
            .clone();
        let cluster_info = stackable_operator::utils::cluster_info::KubernetesClusterInfo {
            cluster_domain: stackable_operator::commons::networking::DomainName::try_from(
                "cluster.local",
            )
            .expect("the cluster info is valid"),
        };
        let props = build(&cluster, TrinoRole::Coordinator, &rg, &cluster_info)
            .expect("authentication properties are valid");
        assert_eq!(props.get("coordinator").map(String::as_str), Some("true"));
        assert_eq!(
            props
                .get("node-scheduler.include-coordinator")
                .map(String::as_str),
            Some("false"),
        );
        assert_eq!(
            props.get("query.max-memory").map(String::as_str),
            Some("50GB")
        );
    }

    /// A coordinator role group with no explicit `replicas` runs one pod — Kubernetes' default
    /// for a `StatefulSet` with `replicas: null` — so it must predict one pod ref, not none.
    /// Predicting none leaves `discovery.uri` out of `config.properties` entirely, and no pod can
    /// find the coordinator.
    #[test]
    fn a_coordinator_without_an_explicit_replica_count_still_sets_the_discovery_uri() {
        const NO_REPLICAS_YAML: &str = r#"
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
                  default: {}
              workers:
                roleGroups:
                  default: {}
        "#;

        let cluster = validated_cluster_from_yaml(NO_REPLICAS_YAML);
        assert_eq!(cluster.cluster_config.coordinator_pod_refs.len(), 1);

        let props = build(
            &cluster,
            TrinoRole::Coordinator,
            &rg(&cluster, &TrinoRole::Coordinator),
            &cluster_info(),
        )
        .expect("authentication properties are valid");
        assert_eq!(
            props.get("discovery.uri").map(String::as_str),
            Some(
                "https://simple-trino-coordinator-default-0.simple-trino-coordinator-default-headless.default.svc.cluster.local:8443"
            )
        );
    }

    fn cluster_with_lineage() -> ValidatedCluster {
        let mut derefs = empty_derefs();
        derefs.resolved_lineage_config = Some(ResolvedLineageConfig {
            properties: BTreeMap::new(),
            dataset_namespace_uri: None,
            volumes: Vec::new(),
            volume_mounts: Vec::new(),
            init_container_extra_start_commands: Vec::new(),
        });
        validated_cluster_from_yaml_with_derefs(MINIMAL_TRINO_YAML, derefs)
    }

    #[test]
    fn coordinator_registers_openlineage_event_listener_config_file() {
        let cluster = cluster_with_lineage();
        let props = build(
            &cluster,
            TrinoRole::Coordinator,
            &rg(&cluster, &TrinoRole::Coordinator),
            &cluster_info(),
        )
        .unwrap();
        // Trino only loads the event listener when it is registered here.
        assert_eq!(
            props.get(EVENT_LISTENER_CONFIG_FILES).map(String::as_str),
            Some("/stackable/rwconfig/event-listener.properties")
        );
    }

    #[test]
    fn coordinator_registers_event_listener_for_overrides_without_lineage() {
        let yaml = minimal_yaml("tls", "{event-listener.name: custom}");
        let cluster = validated_cluster_from_yaml(&yaml);
        let props = build(
            &cluster,
            TrinoRole::Coordinator,
            &rg(&cluster, &TrinoRole::Coordinator),
            &cluster_info(),
        )
        .unwrap();
        assert_eq!(
            props.get(EVENT_LISTENER_CONFIG_FILES).map(String::as_str),
            Some("/stackable/rwconfig/event-listener.properties")
        );
    }

    #[test]
    fn worker_does_not_register_event_listener_config_file() {
        let cluster = cluster_with_lineage();
        let props = build(
            &cluster,
            TrinoRole::Worker,
            &rg(&cluster, &TrinoRole::Worker),
            &cluster_info(),
        )
        .unwrap();
        assert!(!props.contains_key(EVENT_LISTENER_CONFIG_FILES));
    }

    #[test]
    fn no_event_listener_config_file_without_lineage() {
        let cluster = validated_cluster_from_yaml(MINIMAL_TRINO_YAML);
        let props = build(
            &cluster,
            TrinoRole::Coordinator,
            &rg(&cluster, &TrinoRole::Coordinator),
            &cluster_info(),
        )
        .unwrap();
        assert!(!props.contains_key(EVENT_LISTENER_CONFIG_FILES));
    }

    #[test]
    fn server_tls_only_uses_server_keystore_dir_and_http_discovery() {
        let cluster = validated_cluster_from_yaml(SERVER_TLS_ONLY_YAML);
        let props = build(
            &cluster,
            TrinoRole::Coordinator,
            &rg(&cluster, &TrinoRole::Coordinator),
            &cluster_info(),
        )
        .expect("authentication properties are valid");

        assert_eq!(
            props.get("http-server.https.enabled").map(String::as_str),
            Some("true")
        );
        assert_eq!(
            props.get("http-server.https.port").map(String::as_str),
            Some("8443")
        );
        assert_eq!(
            props
                .get("http-server.https.keystore.path")
                .map(String::as_str),
            Some("/stackable/server_tls/keystore.p12"),
        );
        // Server TLS is on, so insecure HTTP access must not be allowed.
        assert_eq!(
            props.get("http-server.authentication.allow-insecure-over-http"),
            None
        );
        // Internal TLS is off: no internal-communication keystore or FQDN address source.
        assert_eq!(
            props.get("internal-communication.https.keystore.path"),
            None
        );
        assert_eq!(props.get("node.internal-address-source"), None);
        // Discovery uses http when internal TLS is disabled.
        assert!(
            props
                .get("discovery.uri")
                .expect("discovery URI property has been set")
                .starts_with("http://")
        );
    }

    #[test]
    fn internal_tls_only_allows_insecure_http_and_uses_internal_keystore_dir() {
        let cluster = validated_cluster_from_yaml(INTERNAL_TLS_ONLY_YAML);
        let props = build(
            &cluster,
            TrinoRole::Coordinator,
            &rg(&cluster, &TrinoRole::Coordinator),
            &cluster_info(),
        )
        .expect("authentication properties are valid");

        assert_eq!(
            props.get("http-server.https.enabled").map(String::as_str),
            Some("true")
        );
        assert_eq!(
            props
                .get("http-server.authentication.allow-insecure-over-http")
                .map(String::as_str),
            Some("true"),
        );
        assert_eq!(
            props.get("http-server.http.port").map(String::as_str),
            Some("8080")
        );
        assert_eq!(
            props
                .get("http-server.https.keystore.path")
                .map(String::as_str),
            Some("/stackable/internal_tls/keystore.p12"),
        );
        // Internal TLS block is present.
        assert_eq!(
            props
                .get("internal-communication.https.keystore.path")
                .map(String::as_str),
            Some("/stackable/internal_tls/keystore.p12"),
        );
        assert_eq!(
            props
                .get("node.internal-address-source")
                .map(String::as_str),
            Some("FQDN")
        );
        // Discovery uses https when internal TLS is enabled.
        assert!(
            props
                .get("discovery.uri")
                .expect("discovery URI property has been set")
                .starts_with("https://")
        );
    }

    #[test]
    fn worker_omits_include_coordinator() {
        let cluster = validated_cluster_from_yaml(MINIMAL_TRINO_YAML);
        let props = build(
            &cluster,
            TrinoRole::Worker,
            &rg(&cluster, &TrinoRole::Worker),
            &cluster_info(),
        )
        .expect("authentication properties are valid");

        assert_eq!(props.get("coordinator").map(String::as_str), Some("false"));
        assert_eq!(props.get("node-scheduler.include-coordinator"), None);
    }

    #[test]
    fn authentication_without_server_tls_errors() {
        // Server TLS off (only internal) plus an enabled authenticator must be rejected.
        let cluster = validated_cluster_from_yaml_with_auth(
            INTERNAL_TLS_ONLY_YAML,
            vec![file_auth_class("file-auth")],
        );
        let err = build(
            &cluster,
            TrinoRole::Coordinator,
            &rg(&cluster, &TrinoRole::Coordinator),
            &cluster_info(),
        )
        .unwrap_err();

        assert!(matches!(err, Error::AuthenticationRequiresTls));
    }

    fn build_for(cluster: &ValidatedCluster, role: TrinoRole) -> BTreeMap<String, String> {
        build(cluster, role.clone(), &rg(cluster, &role), &cluster_info())
            .expect("authentication properties are valid")
    }

    /// With internal TLS, every node must announce its `https://` URI, or the coordinator sends
    /// tasks and the workers exchange data over plaintext HTTP.
    #[test]
    fn internal_tls_requires_https_for_internal_communication() {
        for server_secret_class in ["null", "server-tls"] {
            let cluster = validated_cluster_from_yaml(&tls_yaml(server_secret_class, "tls", "{}"));
            for role in [TrinoRole::Coordinator, TrinoRole::Worker] {
                let props = build_for(&cluster, role.clone());
                assert_eq!(
                    props
                        .get(INTERNAL_COMMUNICATION_HTTPS_REQUIRED)
                        .map(String::as_str),
                    Some("true"),
                    "{role:?} with serverSecretClass {server_secret_class}"
                );
            }
        }
    }

    /// The operator sets the property before the user overrides are applied, so a user can still
    /// turn it off.
    #[test]
    fn config_override_of_internal_https_required_wins() {
        let cluster = validated_cluster_from_yaml(&tls_yaml(
            "tls",
            "tls",
            &format!("{{{INTERNAL_COMMUNICATION_HTTPS_REQUIRED}: \"false\"}}"),
        ));
        let props = build_for(&cluster, TrinoRole::Worker);
        assert_eq!(
            props
                .get(INTERNAL_COMMUNICATION_HTTPS_REQUIRED)
                .map(String::as_str),
            Some("false")
        );
    }

    #[test]
    fn without_internal_tls_no_internal_https_property_is_rendered() {
        for server_secret_class in ["null", "tls"] {
            let cluster = validated_cluster_from_yaml(&tls_yaml(server_secret_class, "null", "{}"));
            for role in [TrinoRole::Coordinator, TrinoRole::Worker] {
                let props = build_for(&cluster, role.clone());
                let internal_https_keys: Vec<_> = props
                    .keys()
                    .filter(|key| key.starts_with("internal-communication.https"))
                    .collect();
                assert!(
                    internal_https_keys.is_empty(),
                    "{role:?} with serverSecretClass {server_secret_class} renders \
                     {internal_https_keys:?}"
                );
            }
        }
    }

    /// With server and internal TLS, nothing uses plaintext HTTP, so Trino must not listen on 8080.
    #[test]
    fn http_connector_disabled_with_server_and_internal_tls() {
        let cluster = validated_cluster_from_yaml(&tls_yaml("tls", "tls", "{}"));
        for role in [TrinoRole::Coordinator, TrinoRole::Worker] {
            let props = build_for(&cluster, role.clone());
            assert_eq!(
                props.get("http-server.http.enabled").map(String::as_str),
                Some("false"),
                "{role:?}"
            );
        }
    }

    /// In every other setup, clients or coordinator-worker traffic use 8080.
    #[rstest]
    #[case::server_tls_only("tls", "null")]
    #[case::internal_tls_only("null", "tls")]
    #[case::no_tls("null", "null")]
    fn http_connector_left_on_without_both_tls(
        #[case] server_secret_class: &str,
        #[case] internal_secret_class: &str,
    ) {
        let cluster = validated_cluster_from_yaml(&tls_yaml(
            server_secret_class,
            internal_secret_class,
            "{}",
        ));
        for role in [TrinoRole::Coordinator, TrinoRole::Worker] {
            let props = build_for(&cluster, role.clone());
            assert_ne!(
                props.get("http-server.http.enabled").map(String::as_str),
                Some("false"),
                "{role:?}"
            );
        }
    }

    /// The operator sets the property before the user overrides are applied, so a user can turn
    /// the connector back on, or off where the operator leaves it on.
    #[rstest]
    #[case::enabled_with_both_tls("tls", "tls", "true")]
    #[case::disabled_without_tls("null", "null", "false")]
    fn config_override_of_http_enabled_wins(
        #[case] server_secret_class: &str,
        #[case] internal_secret_class: &str,
        #[case] value: &str,
    ) {
        let cluster = validated_cluster_from_yaml(&tls_yaml(
            server_secret_class,
            internal_secret_class,
            &format!("{{http-server.http.enabled: \"{value}\"}}"),
        ));
        let props = build_for(&cluster, TrinoRole::Worker);
        assert_eq!(
            props.get("http-server.http.enabled").map(String::as_str),
            Some(value)
        );
    }
}
