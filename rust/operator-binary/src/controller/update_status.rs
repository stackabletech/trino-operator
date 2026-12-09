//! The update_status step in the TrinoCluster controller.

use snafu::{ResultExt, Snafu};
use stackable_operator::{
    client::Client,
    k8s_openapi::api::apps::v1::StatefulSet,
    logging::controller::ReconcilerError,
    status::condition::{
        ClusterCondition, ClusterConditionStatus, ClusterConditionType, HasStatusCondition,
        compute_conditions, operations::ClusterOperationsConditionBuilder,
        reconcile::ReconcileConditionBuilder, statefulset::StatefulSetConditionBuilder,
    },
    v2::cluster_resources::list_deployed_cluster_resources,
};
use strum::{EnumDiscriminants, IntoStaticStr};

use crate::{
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

    #[snafu(display("failed to update the status after a failed reconciliation"))]
    PatchStatus {
        source: stackable_operator::client::Error,
    },
}

type Result<T, E = Error> = std::result::Result<T, E>;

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

/// Patches the conditions and `observedGeneration` in the status of the
/// [`v1alpha1::TrinoCluster`] after a reconciliation failed with the given error.
///
/// All other status fields are not part of the patch and keep their values. There are no applied
/// resources, so the deployed StatefulSets are listed instead.
pub async fn update_status_after_error(
    client: &Client,
    trino: &v1alpha1::TrinoCluster,
    error: &impl ReconcilerError,
) -> Result<()> {
    let deployed = list_deployed_cluster_resources::<StatefulSet>(
        client,
        &PRODUCT_NAME,
        &OPERATOR_NAME,
        &CONTROLLER_NAME,
        trino,
    )
    .await;

    let stateful_sets = match deployed {
        Ok(stateful_sets) => Some(stateful_sets),
        // The status should still be updated, so the error is only logged.
        Err(error) => {
            tracing::warn!(
                error = &error as &dyn std::error::Error,
                "Failed to list the deployed StatefulSets"
            );
            None
        }
    };

    let conditions = build_cluster_conditions_after_error(trino, stateful_sets, error);
    let observed_generation = trino.metadata.generation;

    let previous_observed_generation = trino
        .status
        .as_ref()
        .and_then(|status| status.observed_generation);

    if trino.conditions() != conditions || previous_observed_generation != observed_generation {
        client
            .merge_patch_status(
                trino,
                &build_status_patch_after_error(&conditions, observed_generation),
            )
            .await
            .context(PatchStatusSnafu)?;
    }

    Ok(())
}

/// Computes the cluster status after a successful reconciliation.
fn build_status(
    trino: &v1alpha1::TrinoCluster,
    stateful_sets: Vec<StatefulSet>,
) -> v1alpha1::TrinoClusterStatus {
    // While the reconciliation is paused, it succeeds without applying the spec.
    let reconcile_cond_builder = if trino.spec.cluster_operation.reconciliation_paused {
        ReconcileConditionBuilder::reconciliation_paused()
    } else {
        ReconcileConditionBuilder::synced()
    };

    v1alpha1::TrinoClusterStatus {
        conditions: build_cluster_conditions(trino, Some(stateful_sets), &reconcile_cond_builder),
        observed_generation: trino.metadata.generation,
    }
}

/// Computes the conditions of the cluster.
fn build_cluster_conditions(
    trino: &v1alpha1::TrinoCluster,
    stateful_sets: Option<Vec<StatefulSet>>,
    reconcile_cond_builder: &ReconcileConditionBuilder,
) -> Vec<ClusterCondition> {
    let mut sts_cond_builder = StatefulSetConditionBuilder::default();
    match stateful_sets {
        Some(stateful_sets) => {
            // Trino consists only of StatefulSets, so it is not available without them.
            sts_cond_builder.set_availability_if_empty(ClusterConditionStatus::False);
            for stateful_set in stateful_sets {
                sts_cond_builder.add(stateful_set);
            }
        }
        // The StatefulSets could not be listed.
        None => sts_cond_builder.set_availability_if_empty(ClusterConditionStatus::Unknown),
    }

    let cluster_operation_cond_builder =
        ClusterOperationsConditionBuilder::new(&trino.spec.cluster_operation);

    compute_conditions(
        trino,
        &[
            &sts_cond_builder,
            &cluster_operation_cond_builder,
            reconcile_cond_builder,
        ],
    )
}

/// Computes the conditions of the cluster after a reconciliation failed with the given error.
///
/// The `Stopped` condition keeps its previous value. It is derived from the cluster spec, which
/// was not applied, so the previous value still describes what is deployed.
fn build_cluster_conditions_after_error(
    trino: &v1alpha1::TrinoCluster,
    stateful_sets: Option<Vec<StatefulSet>>,
    error: &impl ReconcilerError,
) -> Vec<ClusterCondition> {
    let previous_stopped = trino
        .conditions()
        .into_iter()
        .find(|condition| condition.type_ == ClusterConditionType::Stopped);

    build_cluster_conditions(
        trino,
        stateful_sets,
        &ReconcileConditionBuilder::not_synced(error),
    )
    .into_iter()
    .filter_map(|condition| {
        if condition.type_ == ClusterConditionType::Stopped {
            previous_stopped.clone()
        } else {
            Some(condition)
        }
    })
    .collect()
}

/// Builds the JSON merge patch for the status after a failed reconciliation. Only the conditions
/// and `observedGeneration` can be determined in this case and all other status fields keep their
/// values.
fn build_status_patch_after_error(
    conditions: &[ClusterCondition],
    observed_generation: Option<i64>,
) -> serde_json::Value {
    serde_json::json!({
        "conditions": conditions,
        "observedGeneration": observed_generation,
    })
}

#[cfg(test)]
mod tests {
    use rstest::rstest;
    use stackable_operator::k8s_openapi::api::apps::v1::{StatefulSetSpec, StatefulSetStatus};

    use super::*;

    /// A cluster at the given generation, as it is before its first reconciliation.
    fn trino(generation: i64) -> v1alpha1::TrinoCluster {
        let mut trino = crate::controller::minimal_trino();
        trino.metadata.generation = Some(generation);
        trino
    }

    #[derive(Debug, EnumDiscriminants, Snafu)]
    #[strum_discriminants(derive(IntoStaticStr))]
    enum ReconcileError {
        #[snafu(display("failed to dereference resources"))]
        Dereference,
    }

    impl ReconcilerError for ReconcileError {
        fn category(&self) -> &'static str {
            ReconcileErrorDiscriminants::from(self).into()
        }
    }

    fn build_synced_cluster_conditions(
        trino: &v1alpha1::TrinoCluster,
        stateful_sets: Option<Vec<StatefulSet>>,
    ) -> Vec<ClusterCondition> {
        build_cluster_conditions(trino, stateful_sets, &ReconcileConditionBuilder::synced())
    }

    fn build_not_synced_cluster_conditions(
        trino: &v1alpha1::TrinoCluster,
        stateful_sets: Option<Vec<StatefulSet>>,
    ) -> Vec<ClusterCondition> {
        build_cluster_conditions_after_error(trino, stateful_sets, &ReconcileError::Dereference)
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
        let conditions = build_synced_cluster_conditions(&trino(1), stateful_sets);

        assert_eq!(
            expected_status,
            condition(&conditions, ClusterConditionType::Available).status
        );
    }

    #[test]
    fn paused_reconciliation_is_shown_in_the_conditions() {
        let mut trino = trino(1);
        trino.spec.cluster_operation.reconciliation_paused = true;

        let conditions = build_synced_cluster_conditions(&trino, Some(vec![stateful_set(1, 1)]));

        assert_eq!(
            ClusterConditionStatus::True,
            condition(&conditions, ClusterConditionType::ReconciliationPaused).status
        );
    }

    #[test]
    fn successful_reconciliation_is_synced() {
        let conditions = build_synced_cluster_conditions(&trino(1), Some(vec![stateful_set(1, 1)]));

        let synced = condition(&conditions, ClusterConditionType::Synced);
        assert_eq!(ClusterConditionStatus::True, synced.status);
        assert_eq!(None, synced.reason);
    }

    #[test]
    fn paused_reconciliation_is_not_synced() {
        let mut trino = trino(1);
        trino.spec.cluster_operation.reconciliation_paused = true;

        let status = build_status(&trino, vec![stateful_set(1, 1)]);

        let synced = condition(&status.conditions, ClusterConditionType::Synced);
        assert_eq!(ClusterConditionStatus::False, synced.status);
        assert_eq!(Some("ReconciliationPaused"), synced.reason.as_deref());
        assert_eq!(Some(1), status.observed_generation);
    }

    #[test]
    fn failed_reconciliation_is_not_synced() {
        let conditions =
            build_not_synced_cluster_conditions(&trino(1), Some(vec![stateful_set(1, 1)]));

        let synced = condition(&conditions, ClusterConditionType::Synced);
        assert_eq!(ClusterConditionStatus::False, synced.status);
        assert_eq!(Some("Dereference"), synced.reason.as_deref());
        assert_eq!(
            Some("failed to dereference resources"),
            synced.message.as_deref()
        );
        // The Pods are still running.
        assert_eq!(
            ClusterConditionStatus::True,
            condition(&conditions, ClusterConditionType::Available).status
        );
    }

    /// The cluster spec was not applied, so a changed `stopped` flag did not take effect.
    #[rstest]
    #[case::not_stopped(false, ClusterConditionStatus::False)]
    #[case::not_started(true, ClusterConditionStatus::True)]
    fn failed_reconciliation_keeps_the_stopped_condition(
        #[case] previously_stopped: bool,
        #[case] expected_status: ClusterConditionStatus,
    ) {
        let mut trino = trino(1);
        trino.spec.cluster_operation.stopped = previously_stopped;
        trino.status = Some(build_status(&trino, vec![stateful_set(1, 1)]));
        trino.spec.cluster_operation.stopped = !previously_stopped;

        let conditions =
            build_not_synced_cluster_conditions(&trino, Some(vec![stateful_set(1, 1)]));

        assert_eq!(
            expected_status,
            condition(&conditions, ClusterConditionType::Stopped).status
        );
    }

    /// Nothing was applied yet, so it is not known whether the cluster is stopped.
    #[test]
    fn failed_first_reconciliation_has_no_stopped_condition() {
        let conditions =
            build_not_synced_cluster_conditions(&trino(1), Some(vec![stateful_set(1, 1)]));

        assert!(
            !conditions
                .iter()
                .any(|condition| condition.type_ == ClusterConditionType::Stopped)
        );
    }

    #[test]
    fn conditions_are_unchanged_if_the_reconciliation_fails_again() {
        let mut trino = trino(1);
        trino.status = Some(v1alpha1::TrinoClusterStatus {
            conditions: build_not_synced_cluster_conditions(&trino, Some(vec![stateful_set(1, 1)])),
            ..v1alpha1::TrinoClusterStatus::default()
        });

        let conditions =
            build_not_synced_cluster_conditions(&trino, Some(vec![stateful_set(1, 1)]));

        assert_eq!(trino.conditions(), conditions);
    }

    /// The patch is hand-written JSON. A renamed status field would still compile, and a status
    /// field set to `null` would be removed by the patch.
    #[test]
    fn status_patch_after_error_contains_only_the_conditions_and_the_observed_generation() {
        let conditions =
            build_not_synced_cluster_conditions(&trino(1), Some(vec![stateful_set(1, 1)]));

        let patch = build_status_patch_after_error(&conditions, Some(1));

        let keys = patch
            .as_object()
            .expect("the patch should be an object")
            .keys()
            .collect::<Vec<_>>();
        assert_eq!(vec!["conditions", "observedGeneration"], keys);

        let status: v1alpha1::TrinoClusterStatus =
            serde_json::from_value(patch).expect("the patch should be a valid status");
        assert_eq!(conditions, status.conditions);
        assert_eq!(Some(1), status.observed_generation);
    }
}
