//! The ports Trino serves, derived from the validated TLS configuration.
//!
//! Mapping the TLS flags onto concrete port numbers / names is a resource-shaping decision, so it
//! lives in the build step rather than on [`ValidatedCluster`].

use stackable_operator::v2::types::common::Port;

use crate::{
    controller::ValidatedCluster,
    crd::{HTTP_PORT, HTTP_PORT_NAME, HTTPS_PORT, HTTPS_PORT_NAME},
};

/// The client-facing port Trino exposes: HTTPS when server TLS is enabled, otherwise HTTP.
pub(crate) fn exposed_port(cluster: &ValidatedCluster) -> Port {
    if cluster.server_tls_enabled() {
        HTTPS_PORT
    } else {
        HTTP_PORT
    }
}

/// The name of the client-facing port (see [`exposed_port`]).
pub(crate) fn exposed_protocol(cluster: &ValidatedCluster) -> &'static str {
    if cluster.server_tls_enabled() {
        HTTPS_PORT_NAME
    } else {
        HTTP_PORT_NAME
    }
}

/// The HTTP(S) ports declared on the Trino Pods and role group headless Services, as
/// `(name, port)` pairs.
///
/// A port is declared when clients or coordinator-worker traffic use it:
///
/// - no TLS: `http` (8080) for both.
/// - internal TLS only: `http` for clients, `https` (8443) for coordinator-worker traffic.
/// - server TLS only: `https` for clients, `http` for coordinator-worker traffic.
/// - server and internal TLS: `https` for both.
///
/// With server and internal TLS, Trino still serves plaintext HTTP on 8080, because the operator
/// does not set `http-server.http.enabled` to `false`. Nothing uses that port, so it is not
/// declared, but it is open on every Pod. This is a known gap, not a design decision.
pub(crate) fn declared_ports(cluster: &ValidatedCluster) -> Vec<(&'static str, Port)> {
    let mut ports = Vec::new();
    if !cluster.server_tls_enabled() || !cluster.internal_tls_enabled() {
        ports.push((HTTP_PORT_NAME, HTTP_PORT));
    }
    if cluster.server_tls_enabled() || cluster.internal_tls_enabled() {
        ports.push((HTTPS_PORT_NAME, HTTPS_PORT));
    }
    ports
}

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::*;
    use crate::controller::build::properties::test_support::{
        tls_yaml, validated_cluster_from_yaml,
    };

    /// Clients and coordinator-worker traffic can use different ports, and each port in use must
    /// be declared.
    #[rstest]
    #[case::no_tls("null", "null", vec![(HTTP_PORT_NAME, HTTP_PORT)])]
    #[case::internal_tls_only("null", "tls", vec![(HTTP_PORT_NAME, HTTP_PORT), (HTTPS_PORT_NAME, HTTPS_PORT)])]
    #[case::server_tls_only("tls", "null", vec![(HTTP_PORT_NAME, HTTP_PORT), (HTTPS_PORT_NAME, HTTPS_PORT)])]
    #[case::server_and_internal_tls("tls", "tls", vec![(HTTPS_PORT_NAME, HTTPS_PORT)])]
    fn declared_ports_follow_tls(
        #[case] server_secret_class: &str,
        #[case] internal_secret_class: &str,
        #[case] expected: Vec<(&'static str, Port)>,
    ) {
        let cluster = validated_cluster_from_yaml(&tls_yaml(
            server_secret_class,
            internal_secret_class,
            "{}",
        ));
        assert_eq!(declared_ports(&cluster), expected);
    }
}
