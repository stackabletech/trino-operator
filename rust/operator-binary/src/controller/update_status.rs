//! The update_status step in the TrinoCluster controller.

use snafu::{ResultExt, Snafu};
use stackable_operator::{
    client::Client,
    k8s_openapi::api::apps::v1::StatefulSet,
    kube::core::DeserializeGuard,
    status::condition::{
        ClusterCondition, compute_conditions, operations::ClusterOperationsConditionBuilder,
        statefulset::StatefulSetConditionBuilder,
    },
    v2::cluster_status,
};
use strum::{EnumDiscriminants, IntoStaticStr};

use crate::{
    built_info,
    controller::{Applied, KubernetesResources},
    crd::v1alpha1,
    trino_controller::{CONTROLLER_NAME, OPERATOR_NAME, PRODUCT_NAME, TRINO_OPERATOR_NAME},
};

#[derive(Snafu, Debug, EnumDiscriminants)]
#[strum_discriminants(derive(IntoStaticStr))]
pub enum Error {
    #[snafu(display("failed to update status"))]
    ApplyStatus {
        source: stackable_operator::client::Error,
    },
}

type Result<T, E = Error> = std::result::Result<T, E>;

/// Patches the conditions in the status of the [`v1alpha1::TrinoCluster`] after a reconciliation
/// failed.
///
/// All other status fields are not part of the patch and keep their values. There are no applied
/// resources, so the deployed StatefulSets are listed instead.
///
/// `observedGeneration` is not changed, so that a value lower than `metadata.generation` shows
/// that the current spec is not applied.
///
/// The error is not part of the status. The controller publishes it as a Kubernetes Event.
///
/// `trino` may be invalid, i.e. it could not be deserialized. The status is updated in this case
/// as well.
pub async fn update_status_after_error(
    client: &Client,
    trino: &DeserializeGuard<v1alpha1::TrinoCluster>,
) {
    let stateful_sets = cluster_status::list_deployed_workloads::<StatefulSet>(
        client,
        &PRODUCT_NAME,
        &OPERATOR_NAME,
        &CONTROLLER_NAME,
        trino,
    )
    .await;
    let sts_cond_builder = StatefulSetConditionBuilder::from_stateful_sets(stateful_sets);

    cluster_status::update_status_after_error(
        client,
        &trino.0,
        |trino| &trino.spec.cluster_operation,
        &[&sts_cond_builder],
    )
    .await;
}

/// Computes the cluster status from the applied resources and patches it onto the
/// [`v1alpha1::TrinoCluster`].
///
/// Takes [`KubernetesResources<Applied>`], so the type system proves that the status is derived
/// from the resources the API server acknowledged and not from the ones we merely built. They are
/// consumed, because this is the last step of the reconciliation pipeline.
///
/// The status is only patched if it changed, so that the operator does not trigger its own watch.
pub async fn update_status(
    client: &Client,
    trino: &v1alpha1::TrinoCluster,
    applied: KubernetesResources<Applied>,
) -> Result<()> {
    let status = build_status(trino, applied.stateful_sets);

    if trino.status.as_ref() != Some(&status) {
        client
            .apply_patch_status(TRINO_OPERATOR_NAME, trino, &status)
            .await
            .context(ApplyStatusSnafu)?;
    }

    Ok(())
}

fn build_status(
    trino: &v1alpha1::TrinoCluster,
    stateful_sets: Vec<StatefulSet>,
) -> v1alpha1::TrinoClusterStatus {
    // A paused reconciliation succeeds without applying the spec, so the operator version which
    // applied it keeps its value.
    let reconciled_by_operator_version = if trino.spec.cluster_operation.reconciliation_paused {
        trino
            .status
            .as_ref()
            .and_then(|status| status.reconciled_by_operator_version.clone())
    } else {
        Some(built_info::PKG_VERSION.to_owned())
    };

    v1alpha1::TrinoClusterStatus {
        conditions: build_cluster_conditions(trino, Some(stateful_sets)),
        observed_generation: trino.metadata.generation,
        reconciled_by_operator_version,
    }
}

fn build_cluster_conditions(
    trino: &v1alpha1::TrinoCluster,
    stateful_sets: Option<Vec<StatefulSet>>,
) -> Vec<ClusterCondition> {
    // Trino consists only of StatefulSets.
    let sts_cond_builder = StatefulSetConditionBuilder::from_stateful_sets(stateful_sets);

    let cluster_operation_cond_builder =
        ClusterOperationsConditionBuilder::new(&trino.spec.cluster_operation);

    compute_conditions(trino, &[&sts_cond_builder, &cluster_operation_cond_builder])
}

#[cfg(test)]
mod tests {
    use rstest::rstest;
    use stackable_operator::{
        k8s_openapi::api::apps::v1::{StatefulSetSpec, StatefulSetStatus},
        status::condition::{ClusterConditionStatus, ClusterConditionType},
    };

    use super::*;

    /// A cluster at the given generation, as it is before its first reconciliation.
    fn trino(generation: i64) -> v1alpha1::TrinoCluster {
        let mut trino = crate::controller::minimal_trino();
        trino.metadata.generation = Some(generation);
        trino
    }

    fn stateful_set(replicas: i32, available_replicas: i32) -> StatefulSet {
        StatefulSet {
            spec: Some(StatefulSetSpec {
                replicas: Some(replicas),
                ..StatefulSetSpec::default()
            }),
            status: Some(StatefulSetStatus {
                available_replicas: Some(available_replicas),
                ..StatefulSetStatus::default()
            }),
            ..StatefulSet::default()
        }
    }

    fn condition(
        conditions: &[ClusterCondition],
        type_: ClusterConditionType,
    ) -> &ClusterCondition {
        conditions
            .iter()
            .find(|condition| condition.type_ == type_)
            .expect("the condition should be set")
    }

    #[test]
    fn successful_reconciliation_sets_the_observed_generation() {
        let status = build_status(&trino(2), vec![stateful_set(1, 1)]);

        assert_eq!(Some(2), status.observed_generation);
        assert_eq!(
            ClusterConditionStatus::True,
            condition(&status.conditions, ClusterConditionType::Available).status
        );
    }

    #[test]
    fn successful_reconciliation_sets_the_operator_version() {
        let status = build_status(&trino(2), vec![stateful_set(1, 1)]);

        assert_eq!(
            Some(built_info::PKG_VERSION),
            status.reconciled_by_operator_version.as_deref()
        );
    }

    #[test]
    fn paused_reconciliation_keeps_the_operator_version() {
        let mut trino = trino(1);
        trino.status = Some(build_status(&trino, vec![stateful_set(1, 1)]));
        if let Some(status) = &mut trino.status {
            status.reconciled_by_operator_version = Some("previous-version".to_owned());
        }
        trino.metadata.generation = Some(2);
        trino.spec.cluster_operation.reconciliation_paused = true;

        let status = build_status(&trino, vec![stateful_set(1, 1)]);

        assert_eq!(Some(2), status.observed_generation);
        assert_eq!(
            Some("previous-version"),
            status.reconciled_by_operator_version.as_deref()
        );
    }

    /// Nothing was applied yet.
    #[test]
    fn paused_first_reconciliation_sets_no_operator_version() {
        let mut trino = trino(1);
        trino.spec.cluster_operation.reconciliation_paused = true;

        let status = build_status(&trino, vec![stateful_set(1, 1)]);

        assert_eq!(Some(1), status.observed_generation);
        assert_eq!(None, status.reconciled_by_operator_version);
    }

    #[test]
    fn status_is_unchanged_if_nothing_changed() {
        let mut trino = trino(1);
        trino.status = Some(build_status(&trino, vec![stateful_set(1, 1)]));

        let status = build_status(&trino, vec![stateful_set(1, 1)]);

        assert_eq!(trino.status, Some(status));
    }

    #[rstest]
    #[case::available(Some(vec![stateful_set(1, 1)]), ClusterConditionStatus::True)]
    #[case::replicas_missing(Some(vec![stateful_set(2, 1)]), ClusterConditionStatus::False)]
    #[case::no_stateful_sets(Some(vec![]), ClusterConditionStatus::False)]
    #[case::unknown(None, ClusterConditionStatus::Unknown)]
    fn availability_is_derived_from_the_stateful_sets(
        #[case] stateful_sets: Option<Vec<StatefulSet>>,
        #[case] expected_status: ClusterConditionStatus,
    ) {
        let conditions = build_cluster_conditions(&trino(1), stateful_sets);

        assert_eq!(
            expected_status,
            condition(&conditions, ClusterConditionType::Available).status
        );
    }

    #[test]
    fn paused_reconciliation_is_shown_in_the_conditions() {
        let mut trino = trino(1);
        trino.spec.cluster_operation.reconciliation_paused = true;

        let conditions = build_cluster_conditions(&trino, Some(vec![stateful_set(1, 1)]));

        assert_eq!(
            ClusterConditionStatus::True,
            condition(&conditions, ClusterConditionType::ReconciliationPaused).status
        );
    }
}
