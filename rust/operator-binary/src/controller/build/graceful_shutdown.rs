//! See docs/modules/trino/pages/operations/graceful-shutdown.adoc for details
//! on how the implementation works
use std::collections::BTreeMap;

use indoc::formatdoc;
use snafu::{ResultExt, Snafu};
use stackable_operator::{
    builder::pod::{PodBuilder, container::ContainerBuilder},
    k8s_openapi::api::core::v1::{ExecAction, LifecycleHandler},
    shared::time::Duration,
};

use crate::{
    controller::{ValidatedCluster, ValidatedTrinoConfig},
    crd::{DEFAULT_WORKER_GRACEFUL_SHUTDOWN_TIMEOUT, ENV_INTERNAL_SECRET, TrinoRole},
};

/// Corresponds to "shutdown.grace-period", which defaults to 2 min.
/// This seems a bit high, as Pod termination - even with no queries running on the worker -
/// takes at least 4 minutes (see <https://trino.io/docs/current/admin/graceful-shutdown.html>).
/// So we set it to 30 seconds, so the Pod termination takes at least 1 minute.
const WORKER_SHUTDOWN_GRACE_PERIOD: Duration = Duration::from_secs(30);

/// The first Trino version which derives the key of its internal JWTs from the shared secret with
/// HKDF-SHA256 (trinodb/trino commit 207c4ecd77). Earlier versions use the SHA-256 hash of the secret.
const HKDF_INTERNAL_KEY_SINCE_TRINO_VERSION: u16 = 480;

/// Safety puffer to guarantee the graceful shutdown works every time.
const WORKER_GRACEFUL_SHUTDOWN_SAFETY_OVERHEAD: Duration = Duration::from_secs(10);

#[derive(Debug, Snafu)]
pub enum Error {
    #[snafu(display("failed to set terminationGracePeriod"))]
    SetTerminationGracePeriod {
        source: stackable_operator::builder::pod::Error,
    },
}

/// Computes the graceful-shutdown-related properties for the role's
/// `config.properties` file from a [`ValidatedCluster`].
pub fn graceful_shutdown_config_properties(
    cluster: &ValidatedCluster,
    role: TrinoRole,
) -> BTreeMap<String, String> {
    match role {
        TrinoRole::Coordinator => {
            // Only set query.max-execution-time if fault tolerant execution is not configured.
            // With fault tolerant execution enabled, queries can be retried and run indefinitely.
            if cluster.cluster_config.fault_tolerant_execution.is_none() {
                let min_worker_graceful_shutdown_timeout =
                    min_worker_graceful_shutdown_timeout(cluster);
                // We know that queries taking longer than the minimum gracefulShutdownTimeout are subject to failure.
                // Read operator docs for reasoning.
                BTreeMap::from([(
                    "query.max-execution-time".to_string(),
                    format!("{}s", min_worker_graceful_shutdown_timeout.as_secs()),
                )])
            } else {
                BTreeMap::new()
            }
        }
        TrinoRole::Worker => BTreeMap::from([(
            "shutdown.grace-period".to_string(),
            format!("{}s", WORKER_SHUTDOWN_GRACE_PERIOD.as_secs()),
        )]),
    }
}

/// Returns the minimal `gracefulShutdownTimeout` across all worker role-groups
fn min_worker_graceful_shutdown_timeout(
    cluster: &ValidatedCluster,
) -> stackable_operator::shared::time::Duration {
    cluster
        .worker_role_group_configs
        .values()
        .filter_map(|rg| rg.config.graceful_shutdown_timeout)
        .min()
        .unwrap_or(DEFAULT_WORKER_GRACEFUL_SHUTDOWN_TIMEOUT)
}

/// Builds the script of the worker's preStop hook, which asks the worker to shut down gracefully.
///
/// The request authenticates with Trino's internal JWT (`X-Trino-Internal-Bearer`), which is signed
/// with a key derived from `internal-communication.shared-secret`. Trino skips the authorization
/// check for such requests, so no OPA rule is needed, and nobody who doesn't know the secret can
/// trigger the shutdown. In particular the endpoint must not trust a caller-supplied user name
/// (`X-Trino-User`), as every Pod that can reach the worker could send it.
///
/// The key derivation and the HS256 signature mirror `io.trino.server.InternalAuthenticationManager`,
/// which derives the key differently depending on the Trino version:
///
/// - since Trino 480: HKDF-SHA256 (empty salt, info `internal-communication`, 32 bytes)
/// - before: the SHA-256 hash of the secret
///
/// Neither `curl -v` nor `set -x` may be used here, as both would write the token to the log.
fn worker_pre_stop_script(
    trino_version: u16,
    protocol: &str,
    host: &str,
    port: impl std::fmt::Display,
    termination_grace_period_seconds: u64,
) -> String {
    let secret = ENV_INTERNAL_SECRET.as_ref();
    let key_derivation = if trino_version >= HKDF_INTERNAL_KEY_SINCE_TRINO_VERSION {
        formatdoc!(
            r#"
            key_hex="$(printf '%s' "${{{secret}}}" | hex)"
            key="$(openssl kdf -keylen 32 -kdfopt digest:SHA256 -kdfopt "hexkey:$key_hex" -kdfopt info:internal-communication -binary HKDF | hex)""#
        )
    } else {
        formatdoc!(
            r#"
            key="$(printf '%s' "${{{secret}}}" | openssl dgst -sha256 -binary | hex)""#
        )
    };
    // The curl does not block, but the worker process will terminate automatically once the
    // graceful shutdown is complete. As the Pod gets a normal SIGTERM sent once the hook
    // exited, we need to block this call for at least the same time terminationGracePeriodSeconds
    // does, so that we don't kill the Pod before the terminationGracePeriodSeconds is reached.
    formatdoc!(
        r#"
        base64url() {{ openssl base64 -A | tr '+/' '-_' | tr -d '='; }}
        hex() {{ od -An -tx1 | tr -d ' \n'; }}
        {key_derivation}
        header="$(printf '%s' '{{"alg":"HS256"}}' | base64url)"
        payload="$(printf '{{"sub":"graceful-shutdown","exp":%s}}' "$(( $(date +%s) + 300 ))" | base64url)"
        signature="$(printf '%s.%s' "$header" "$payload" | openssl dgst -sha256 -mac HMAC -macopt "hexkey:$key" -binary | base64url)"
        curl --silent --show-error --fail --insecure -X PUT -d '"SHUTTING_DOWN"' -H 'Content-type: application/json' -H "X-Trino-Internal-Bearer: $header.$payload.$signature" -H 'X-Trino-Source: Stackable data platform' {protocol}://{host}:{port}/v1/info/state >> /proc/1/fd/1 2>&1
        echo 'Successfully sent graceful shutdown command' >> /proc/1/fd/1 2>&1
        echo 'Sleeping {termination_grace_period_seconds} seconds' >> /proc/1/fd/1 2>&1
        sleep {termination_grace_period_seconds}"#
    )
}

pub fn add_graceful_shutdown_config(
    cluster: &ValidatedCluster,
    role: &TrinoRole,
    merged_config: &ValidatedTrinoConfig,
    pod_builder: &mut PodBuilder,
    trino_builder: &mut ContainerBuilder,
) -> Result<(), Error> {
    // This must be always set by the merge mechanism, as we provide a default value,
    // users can not disable graceful shutdown.
    if let Some(graceful_shutdown_timeout) = merged_config.graceful_shutdown_timeout {
        match role {
            TrinoRole::Coordinator => {
                pod_builder
                    .termination_grace_period(&graceful_shutdown_timeout)
                    .context(SetTerminationGracePeriodSnafu)?;
            }
            TrinoRole::Worker => {
                // We could stick `graceful_shutdown_timeout` into the Pod's `termination_grace_period_seconds` and subtract all the overheads
                // from it and use that for `query.max-execution-time`. However, as `query.max-execution-time` is user-facing, we set to the configured
                // `graceful_shutdown_timeout` and add the overhead to the Pod's `termination_grace_period_seconds`.
                let termination_grace_period = graceful_shutdown_timeout
                    + 2 * WORKER_SHUTDOWN_GRACE_PERIOD
                    + WORKER_GRACEFUL_SHUTDOWN_SAFETY_OVERHEAD;
                let termination_grace_period_seconds = termination_grace_period.as_secs();

                pod_builder
                    .termination_grace_period(&termination_grace_period)
                    .context(SetTerminationGracePeriodSnafu)?;
                trino_builder.lifecycle_pre_stop(LifecycleHandler {
                    exec: Some(ExecAction {
                        command: Some(vec![
                            "/bin/bash".to_string(),
                            // No `-x`: it would trace the internal secret and the token into the container log.
                            "-euo".to_string(),
                            "pipefail".to_string(),
                            "-c".to_string(),
                            worker_pre_stop_script(
                                cluster.numeric_product_version,
                                super::ports::exposed_protocol(cluster),
                                "127.0.0.1",
                                super::ports::exposed_port(cluster),
                                termination_grace_period_seconds,
                            ),
                        ]),
                    }),
                    ..Default::default()
                });
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use stackable_operator::{
        shared::time::Duration, v2::builder::pod::container::new_container_builder,
    };

    use super::*;
    use crate::{
        config::fault_tolerant_execution::ResolvedFaultTolerantExecutionConfig,
        controller::build::properties::test_support::{
            MINIMAL_TRINO_YAML, empty_derefs, tls_yaml, validated_cluster_from_yaml,
            validated_cluster_from_yaml_with_derefs,
        },
        crd::Container,
    };

    /// A worker role group without an explicit `gracefulShutdownTimeout` falls back to the
    /// product default.
    #[test]
    fn min_worker_timeout_defaults() {
        let cluster = validated_cluster_from_yaml(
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
                catalogLabelSelector: {}
              coordinators:
                roleGroups:
                  default:
                    replicas: 1
              workers:
                roleGroups:
                  default:
                    replicas: 1
            "#,
        );
        assert_eq!(
            min_worker_graceful_shutdown_timeout(&cluster),
            DEFAULT_WORKER_GRACEFUL_SHUTDOWN_TIMEOUT
        );
    }

    /// A role-level `gracefulShutdownTimeout` is merged into every worker role group.
    #[test]
    fn min_worker_timeout_from_role() {
        let cluster = validated_cluster_from_yaml(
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
                catalogLabelSelector: {}
              coordinators:
                roleGroups:
                  default:
                    replicas: 1
              workers:
                config:
                  gracefulShutdownTimeout: 42h
                roleGroups:
                  default:
                    replicas: 1
            "#,
        );
        assert_eq!(
            min_worker_graceful_shutdown_timeout(&cluster),
            Duration::from_hours_unchecked(42)
        );
    }

    /// The minimum is taken across all worker role groups (role <- role-group merge applied).
    #[test]
    fn min_worker_timeout_across_role_groups() {
        let cluster = validated_cluster_from_yaml(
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
                catalogLabelSelector: {}
              coordinators:
                roleGroups:
                  default:
                    replicas: 1
              workers:
                config:
                  gracefulShutdownTimeout: 42h
                roleGroups:
                  normal:
                    replicas: 1
                  short:
                    replicas: 1
                    config:
                      gracefulShutdownTimeout: 5m
                  long:
                    replicas: 1
                    config:
                      gracefulShutdownTimeout: 7d
            "#,
        );
        assert_eq!(
            min_worker_graceful_shutdown_timeout(&cluster),
            Duration::from_minutes_unchecked(5)
        );
    }

    fn fte_derefs() -> crate::controller::dereference::DereferencedObjects {
        let mut derefs = empty_derefs();
        derefs.resolved_fte_config = Some(ResolvedFaultTolerantExecutionConfig {
            config_properties: BTreeMap::new(),
            exchange_manager_properties: BTreeMap::new(),
            volumes: Vec::new(),
            volume_mounts: Vec::new(),
            init_container_extra_start_commands: Vec::new(),
        });
        derefs
    }

    #[test]
    fn coordinator_props_set_query_max_execution_time_without_fte() {
        let cluster = validated_cluster_from_yaml(MINIMAL_TRINO_YAML);
        let props = graceful_shutdown_config_properties(&cluster, TrinoRole::Coordinator);
        // The default worker graceful-shutdown timeout is 60 minutes (3600s).
        assert_eq!(
            props.get("query.max-execution-time").map(String::as_str),
            Some("3600s")
        );
    }

    #[test]
    fn coordinator_props_empty_with_fault_tolerant_execution() {
        let cluster = validated_cluster_from_yaml_with_derefs(MINIMAL_TRINO_YAML, fte_derefs());
        let props = graceful_shutdown_config_properties(&cluster, TrinoRole::Coordinator);
        // With fault-tolerant execution, queries may be retried, so no max-execution-time is set.
        assert!(props.is_empty());
    }

    #[test]
    fn worker_props_set_shutdown_grace_period() {
        let cluster = validated_cluster_from_yaml(MINIMAL_TRINO_YAML);
        let props = graceful_shutdown_config_properties(&cluster, TrinoRole::Worker);
        assert_eq!(
            props.get("shutdown.grace-period").map(String::as_str),
            Some("30s")
        );
    }

    #[test]
    fn worker_termination_grace_period_adds_overhead_and_sets_pre_stop() {
        let cluster = validated_cluster_from_yaml(MINIMAL_TRINO_YAML);
        let merged = &cluster
            .worker_role_group_configs
            .values()
            .next()
            .expect("the fixture defines a worker role group")
            .config;
        let mut pod_builder = PodBuilder::new();
        let mut trino_builder = new_container_builder(Container::Trino.name());
        add_graceful_shutdown_config(
            &cluster,
            &TrinoRole::Worker,
            merged,
            &mut pod_builder,
            &mut trino_builder,
        )
        .expect("the graceful shutdown config applies to the worker");

        // Default worker timeout 3600s + 2 * 30s grace + 10s safety = 3670s.
        let spec = pod_builder
            .build_template()
            .spec
            .expect("the pod template has a spec");
        assert_eq!(spec.termination_grace_period_seconds, Some(3670));

        let command = trino_builder
            .build()
            .lifecycle
            .expect("the worker container has a lifecycle")
            .pre_stop
            .expect("the worker lifecycle has a pre-stop hook")
            .exec
            .expect("the pre-stop hook is an exec action")
            .command
            .expect("the exec action has a command");
        assert!(command.iter().any(|arg| arg.contains("sleep 3670")));
        assert!(
            command
                .iter()
                .any(|arg| arg.contains("X-Trino-Internal-Bearer")),
            "the hook authenticates with the internal JWT"
        );
    }

    #[test]
    fn coordinator_termination_grace_period_has_no_overhead_or_pre_stop() {
        let cluster = validated_cluster_from_yaml(MINIMAL_TRINO_YAML);
        let merged = &cluster
            .coordinator_role_group_configs
            .values()
            .next()
            .expect("the fixture defines a coordinator role group")
            .config;
        let mut pod_builder = PodBuilder::new();
        let mut trino_builder = new_container_builder(Container::Trino.name());
        add_graceful_shutdown_config(
            &cluster,
            &TrinoRole::Coordinator,
            merged,
            &mut pod_builder,
            &mut trino_builder,
        )
        .expect("the graceful shutdown config applies to the coordinator");

        // The coordinator default timeout (900s) is used verbatim, with no overhead.
        let spec = pod_builder
            .build_template()
            .spec
            .expect("the pod template has a spec");
        assert_eq!(spec.termination_grace_period_seconds, Some(900));
        // Coordinators do not get a graceful-shutdown pre-stop hook.
        assert!(trino_builder.build().lifecycle.is_none());
    }

    /// With server and internal TLS, Trino does not listen on 8080, so the preStop hook has to send
    /// its shutdown request to 8443 over https.
    #[test]
    fn pre_stop_hook_uses_https_port_with_server_and_internal_tls() {
        let cluster = validated_cluster_from_yaml(&tls_yaml("tls", "tls", "{}"));
        let merged = &cluster
            .worker_role_group_configs
            .values()
            .next()
            .expect("the fixture defines a worker role group")
            .config;
        let mut pod_builder = PodBuilder::new();
        let mut trino_builder = new_container_builder(Container::Trino.name());
        add_graceful_shutdown_config(
            &cluster,
            &TrinoRole::Worker,
            merged,
            &mut pod_builder,
            &mut trino_builder,
        )
        .expect("the graceful shutdown config applies to the worker");

        let command = trino_builder
            .build()
            .lifecycle
            .expect("the worker container has a lifecycle")
            .pre_stop
            .expect("the worker lifecycle has a pre-stop hook")
            .exec
            .expect("the pre-stop hook is an exec action")
            .command
            .expect("the exec action has a command");
        let script = command.last().expect("the command has a script");
        assert!(
            script.contains(" https://127.0.0.1:8443/v1/info/state "),
            "the shutdown request goes to https on 8443: {script}"
        );
        assert!(!script.contains(":8080"), "{script}");
    }

    /// The shutdown request must authenticate with the internal JWT, not with a user name that any
    /// Pod reaching the worker could send (security-quality#3).
    #[test]
    fn pre_stop_script_authenticates_with_internal_jwt() {
        let script = worker_pre_stop_script(481, "https", "127.0.0.1", 8443, 3670);

        assert!(script.contains("X-Trino-Internal-Bearer: "));
        assert!(script.contains("${INTERNAL_SECRET}"));
        assert!(script.contains("info:internal-communication"));
        assert!(
            !script.contains("X-Trino-User") && !script.contains("graceful-shutdown-user"),
            "the shutdown must not rely on a caller-supplied user name: {script}"
        );
        // These would write the token or the secret to the container log.
        assert!(!script.contains("curl -v") && !script.contains("--verbose"));
        assert!(script.contains("https://127.0.0.1:8443/v1/info/state"));
        assert!(script.ends_with("sleep 3670"));
    }

    /// Trino changed the derivation of the internal JWT key in 480. Using the wrong one makes the
    /// worker reject the shutdown request with a 401, which fails the hook.
    #[test]
    fn pre_stop_script_derives_the_key_like_the_trino_version() {
        for version in [451, 477, 479] {
            let script = worker_pre_stop_script(version, "https", "127.0.0.1", 8443, 70);
            assert!(!script.contains("openssl kdf"), "Trino {version}: {script}");
        }
        for version in [480, 481, 483] {
            let script = worker_pre_stop_script(version, "https", "127.0.0.1", 8443, 70);
            assert!(script.contains("openssl kdf"), "Trino {version}: {script}");
        }
    }

    /// Runs the key derivation for real. The expected keys are those Trino accepts for the secret
    /// `testsecret`: verified against Trino 477 and 481 respectively.
    #[test]
    #[cfg_attr(
        target_os = "macos",
        ignore = "needs OpenSSL >= 3 (`openssl kdf`), macOS ships LibreSSL which doesn't have kdf"
    )]
    fn pre_stop_script_computes_the_key_trino_expects() {
        for (version, expected_key) in [
            (
                477,
                "59953998e54a579be74c1b7344cd55c64981451b066a35c9d7baf5497f16d865",
            ),
            (
                481,
                "cf37d2c2b75e0075985171bb4892d1eaef6dc650011c2bda9d364e21b70964e7",
            ),
        ] {
            let script = worker_pre_stop_script(version, "https", "127.0.0.1", 8443, 70);
            let until_key: Vec<&str> = script
                .lines()
                .take_while(|line| !line.starts_with("header="))
                .collect();
            let output = std::process::Command::new("bash")
                .args(["-euo", "pipefail", "-c"])
                .arg(format!("{}\nprintf '%s' \"$key\"", until_key.join("\n")))
                .env("INTERNAL_SECRET", "testsecret")
                .output()
                .expect("bash is available");
            assert!(output.status.success(), "{output:?}");
            assert_eq!(
                String::from_utf8(output.stdout).expect("the key is hex"),
                expected_key,
                "Trino {version}"
            );
        }
    }

    #[test]
    fn pre_stop_script_is_valid_bash() {
        let script = worker_pre_stop_script(481, "http", "127.0.0.1", 8080, 70);
        let status = std::process::Command::new("bash")
            .args(["-n", "-c", &script])
            .status()
            .expect("bash is available");
        assert!(status.success(), "invalid bash:\n{script}");
    }
}
