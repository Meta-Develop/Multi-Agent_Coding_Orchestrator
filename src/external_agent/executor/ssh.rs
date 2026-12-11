use super::types::*;

/// Object-safe remote executor lifecycle used internally by the future supervisor
/// integration seam. [`LocalExecutor`](super::LocalExecutor) intentionally preserves
/// the existing atomic callback instead of pretending to implement this lifecycle.
pub trait AgentExecutor: Send + Sync {
    fn stage(&self, request: StageRequest) -> ExecutorResult<Effect<StagedAssignment>>;
    fn launch(&self, request: LaunchRequest) -> ExecutorResult<Effect<LaunchReceipt>>;
    fn status(&self, request: StatusRequest) -> ExecutorResult<ExecutionStatus>;
    fn wait(&self, request: WaitRequest) -> ExecutorResult<WaitOutcome>;
    fn terminate(&self, request: TerminateRequest) -> ExecutorResult<Effect<TerminationReceipt>>;
    /// Validate and return remote candidate evidence without performing cleanup.
    fn collect(&self, request: CollectRequest) -> ExecutorResult<Effect<CollectedResult>>;
    /// Explicit cleanup effect for use after durable persistence and local recapture.
    fn cleanup(&self, request: CleanupRequest) -> ExecutorResult<Effect<CleanupReceipt>>;
}

/// Typed transport boundary for the fixed remote helper.
///
/// Implementations receive structured envelopes only. This interface exposes no
/// command string, shell interpolation surface, process launcher, or credential.
/// Every implementation must enforce the request's [`TransportReadLimits`] while
/// decoding length prefixes and before allocating response buffers. The bounded
/// artifact constructors are a second validation layer, not permission to decode
/// an unbounded remote response first.
pub trait SshTransport: Send + Sync {
    /// Revalidate local trust material without starting any subprocess.
    /// Called before the coordinator opens repository authentication state.
    fn validate_trust_without_spawn(&self) -> ExecutorResult<()> {
        Ok(())
    }

    /// Check local prerequisites without contacting the remote helper. Called
    /// before durable intent; failures must be actionable and safe to retry.
    fn preflight(&self) -> ExecutorResult<()> {
        Ok(())
    }
    fn stage(&self, request: StageTransportRequest) -> TransportCall<StageTransportReceipt>;
    fn launch(&self, request: LaunchTransportRequest) -> TransportCall<LaunchReceipt>;
    fn status(&self, request: StatusTransportRequest) -> TransportCall<StatusReceipt>;
    fn wait(&self, request: WaitTransportRequest) -> TransportCall<WaitReceipt>;
    fn control(&self, request: ControlTransportRequest) -> TransportCall<ControlReceipt>;
    fn collect(&self, request: CollectionTransportRequest) -> TransportCall<CollectionReceipt>;
    fn cleanup(&self, request: CleanupTransportRequest) -> TransportCall<CleanupReceipt>;
    fn discard_stage(&self, _request: StageTransportRequest) -> TransportCall<DiscardStageReceipt> {
        TransportCall::NotStarted(TransportNotStarted::new(
            "transport does not support safe prelaunch stage cleanup".into(),
        ))
    }
    fn discard_confirmed_stage(
        &self,
        _request: ConfirmedStageDiscardRequest,
    ) -> TransportCall<DiscardStageReceipt> {
        TransportCall::NotStarted(TransportNotStarted::new(
            "transport does not support identity-bound stage cleanup".into(),
        ))
    }
}

#[derive(Debug)]
pub struct SshExecutor<T> {
    target: SshTargetConfig,
    transport: T,
}

impl<T> SshExecutor<T> {
    pub fn new(target: SshTargetConfig, transport: T) -> Self {
        Self { target, transport }
    }

    pub fn target(&self) -> &SshTargetConfig {
        &self.target
    }

    pub fn transport(&self) -> &T {
        &self.transport
    }
}

impl<T: SshTransport> AgentExecutor for SshExecutor<T> {
    fn stage(&self, request: StageRequest) -> ExecutorResult<Effect<StagedAssignment>> {
        self.require_target_host(&request.identity.host_id)?;
        request.manifest.revalidate()?;
        request.collection.revalidate_for(
            &request.identity,
            request.manifest.digest(),
            request.launch_spec.digest(),
        )?;
        validate_staged_output_declarations(&request.manifest, request.collection.policy())?;
        validate_manifest_launch_spec(&request.manifest, &request.launch_spec)?;
        let expected_key = derive_assignment_key(
            "stage",
            &request.identity,
            request.manifest.digest(),
            &request.collection,
        );
        if request.key != expected_key {
            return Err(ExecutorError::InvalidField {
                field: "stage idempotency key",
                reason: "is not bound to the assignment, manifest, launch spec, and collection authority"
                    .to_string(),
            });
        }
        let key = request.key.clone();
        let lookup = StageLookup {
            identity: request.identity.clone(),
            manifest_digest: request.manifest.digest().clone(),
            launch_spec_digest: request.launch_spec.digest().clone(),
            policy_digest: request.collection.policy_digest().clone(),
            collection_key: request.collection.collection_key().clone(),
            stage_key: key.clone(),
            operator_only: true,
        };
        let call = self.transport.stage(StageTransportRequest {
            target: self.target.clone(),
            stage: request.clone(),
        });
        let receipt = match call {
            TransportCall::Response(receipt) => receipt,
            TransportCall::NotStarted(error) => return Err(error.into()),
            TransportCall::LostResponse { detail } => {
                return Ok(Effect::Uncertain(Box::new(UncertainEffect {
                    operation: Operation::Stage,
                    key,
                    reconciliation: ReconciliationTarget::StageOperator(lookup),
                    detail,
                })));
            }
        };
        let validation = require_protocol(Operation::Stage, receipt.protocol_version)
            .and_then(|()| {
                require_equal(
                    Operation::Stage,
                    &receipt.key,
                    &key,
                    "idempotency key does not match the request",
                )
            })
            .and_then(|()| {
                require_equal(
                    Operation::Stage,
                    &receipt.identity,
                    &request.identity,
                    "assignment identity does not match the request",
                )
            })
            .and_then(|()| {
                require_equal(
                    Operation::Stage,
                    &receipt.staged_digest,
                    request.manifest.digest(),
                    "staged digest does not match the manifest",
                )
            });
        if let Err(error) = validation {
            return Ok(Effect::Uncertain(Box::new(UncertainEffect {
                operation: Operation::Stage,
                key,
                reconciliation: ReconciliationTarget::StageOperator(lookup),
                detail: error.to_string(),
            })));
        }
        Ok(Effect::Confirmed(StagedAssignment {
            identity: request.identity,
            staged_digest: receipt.staged_digest,
            session_id: receipt.session_id,
            workspace_id: receipt.workspace_id,
            manifest: request.manifest,
            launch_spec: request.launch_spec,
            collection: request.collection,
        }))
    }

    fn launch(&self, request: LaunchRequest) -> ExecutorResult<Effect<LaunchReceipt>> {
        self.require_target_host(&request.staged.identity.host_id)?;
        validate_launch_manifest(&request)?;
        let submitted = SubmittedLaunchIdentity::for_launch(&request.staged);
        let call = self.transport.launch(LaunchTransportRequest {
            target: self.target.clone(),
            submitted: submitted.clone(),
            argv: request.staged.launch_spec.argv,
            stdin: request.staged.launch_spec.stdin,
            deadline: request.staged.launch_spec.deadline,
        });
        let receipt = match call {
            TransportCall::Response(receipt) => receipt,
            TransportCall::NotStarted(error) => return Err(error.into()),
            TransportCall::LostResponse { detail } => {
                return Ok(Effect::Uncertain(Box::new(UncertainEffect {
                    operation: Operation::Launch,
                    key: submitted.launch_key.clone(),
                    reconciliation: ReconciliationTarget::Execution(ExecutionQuery::Submitted(
                        submitted,
                    )),
                    detail,
                })));
            }
        };
        if let Err(error) = validate_launch_receipt(&submitted, &receipt) {
            return Ok(Effect::Uncertain(Box::new(UncertainEffect {
                operation: Operation::Launch,
                key: submitted.launch_key.clone(),
                reconciliation: ReconciliationTarget::Execution(ExecutionQuery::Submitted(
                    submitted,
                )),
                detail: error.to_string(),
            })));
        }
        Ok(Effect::Confirmed(receipt))
    }

    fn status(&self, request: StatusRequest) -> ExecutorResult<ExecutionStatus> {
        self.require_query_host(&request.query)?;
        let key = derive_query_key("status", &request.query);
        let call = self.transport.status(StatusTransportRequest {
            target: self.target.clone(),
            key: key.clone(),
            query: request.query.clone(),
        });
        let receipt = match call {
            TransportCall::Response(receipt) => receipt,
            TransportCall::NotStarted(error) => return Err(error.into()),
            TransportCall::LostResponse { detail } => {
                return Err(ExecutorError::TransportLost {
                    operation: Operation::Status,
                    detail,
                });
            }
        };
        require_protocol(Operation::Status, receipt.protocol_version)?;
        require_equal(
            Operation::Status,
            &receipt.key,
            &key,
            "idempotency key does not match the request",
        )?;
        require_equal(
            Operation::Status,
            &receipt.query,
            &request.query,
            "status query does not match the request",
        )?;
        if let Some(identity) = receipt.status.identity() {
            require_identity_matches_query(Operation::Status, identity, &request.query)?;
        }
        Ok(receipt.status)
    }

    fn wait(&self, request: WaitRequest) -> ExecutorResult<WaitOutcome> {
        self.require_target_host(&request.identity.host_id)?;
        let key = derive_wait_key("wait", &request.identity, request.spec.max_wait);
        let receipt = self.call_wait(
            Operation::Wait,
            key,
            request.identity,
            request.spec.max_wait,
        )?;
        Ok(receipt.outcome)
    }

    fn terminate(&self, request: TerminateRequest) -> ExecutorResult<Effect<TerminationReceipt>> {
        self.require_target_host(&request.identity.host_id)?;
        let term_key = derive_control_key(
            "terminate-term",
            &request.identity,
            ControlSignal::Term,
            &request.policy,
        );
        let term = match self.call_control(
            Operation::TerminateTerm,
            term_key.clone(),
            request.identity.clone(),
            ControlSignal::Term,
        )? {
            Effect::Confirmed(receipt) => receipt,
            Effect::Uncertain(uncertain) => return Ok(Effect::Uncertain(uncertain)),
        };

        let grace_key = derive_wait_key(
            "terminate-grace-wait",
            &request.identity,
            request.policy.term_grace,
        );
        let after_term = match self.call_wait_effect(
            Operation::TerminateGraceWait,
            grace_key,
            request.identity.clone(),
            request.policy.term_grace,
        )? {
            Effect::Confirmed(receipt) => receipt.outcome,
            Effect::Uncertain(uncertain) => return Ok(Effect::Uncertain(uncertain)),
        };

        if !after_term.is_running() {
            return Ok(Effect::Confirmed(TerminationReceipt {
                term,
                after_term,
                kill: None,
                after_kill: None,
            }));
        }

        let kill_key = derive_control_key(
            "terminate-kill",
            &request.identity,
            ControlSignal::Kill,
            &request.policy,
        );
        let kill = match self.call_control(
            Operation::TerminateKill,
            kill_key,
            request.identity.clone(),
            ControlSignal::Kill,
        )? {
            Effect::Confirmed(receipt) => receipt,
            Effect::Uncertain(uncertain) => return Ok(Effect::Uncertain(uncertain)),
        };

        let kill_wait_key = derive_wait_key(
            "terminate-kill-wait",
            &request.identity,
            request.policy.kill_wait,
        );
        let after_kill = match self.call_wait_effect(
            Operation::TerminateKillWait,
            kill_wait_key,
            request.identity.clone(),
            request.policy.kill_wait,
        )? {
            Effect::Confirmed(receipt) => receipt.outcome,
            Effect::Uncertain(uncertain) => return Ok(Effect::Uncertain(uncertain)),
        };

        Ok(Effect::Confirmed(TerminationReceipt {
            term,
            after_term,
            kill: Some(kill),
            after_kill: Some(after_kill),
        }))
    }

    fn collect(&self, request: CollectRequest) -> ExecutorResult<Effect<CollectedResult>> {
        self.require_target_host(&request.identity.host_id)?;
        validate_execution_collection_authority(&request.identity)?;
        let authority = request.identity.collection_authority().clone();
        let policy = authority.policy().clone();
        let policy_digest = authority.policy_digest().clone();
        let key = authority.collection_key().clone();
        let read_limits = TransportReadLimits::for_policy(&policy)?;
        let call = self.transport.collect(CollectionTransportRequest {
            target: self.target.clone(),
            key: key.clone(),
            identity: request.identity.clone(),
            policy: policy.clone(),
            policy_digest: policy_digest.clone(),
            read_limits,
        });
        let receipt = match call {
            TransportCall::Response(receipt) => receipt,
            TransportCall::NotStarted(error) => return Err(error.into()),
            TransportCall::LostResponse { detail } => {
                return Ok(Effect::Uncertain(Box::new(UncertainEffect {
                    operation: Operation::Collect,
                    key: key.clone(),
                    reconciliation: ReconciliationTarget::Collection(CollectionLookup {
                        identity: request.identity,
                        policy_digest,
                        collection_key: key,
                    }),
                    detail,
                })));
            }
        };
        if let Err(error) =
            validate_collection_envelope(&request.identity, &policy_digest, &key, &receipt)
        {
            return Ok(Effect::Uncertain(Box::new(UncertainEffect {
                operation: Operation::Collect,
                key: key.clone(),
                reconciliation: ReconciliationTarget::Collection(CollectionLookup {
                    identity: request.identity,
                    policy_digest,
                    collection_key: key,
                }),
                detail: error.to_string(),
            })));
        }
        Ok(Effect::Confirmed(restore_collection_receipt(
            &request.identity,
            receipt,
        )?))
    }

    fn cleanup(&self, request: CleanupRequest) -> ExecutorResult<Effect<CleanupReceipt>> {
        self.require_target_host(&request.identity.host_id)?;
        validate_execution_collection_authority(&request.identity)?;
        let expected_key = derive_execution_key("cleanup", &request.identity);
        if request.key != expected_key {
            return Err(ExecutorError::InvalidField {
                field: "cleanup idempotency key",
                reason: "is not bound to the exact execution identity".to_string(),
            });
        }
        self.call_cleanup(request)
    }
}

impl<T: SshTransport> SshExecutor<T> {
    fn require_target_host(&self, host: &HostId) -> ExecutorResult<()> {
        if host == &self.target.host_id {
            Ok(())
        } else {
            Err(ExecutorError::InvalidField {
                field: "host id",
                reason: "does not match the operator-selected SSH target".to_string(),
            })
        }
    }

    fn require_query_host(&self, query: &ExecutionQuery) -> ExecutorResult<()> {
        match query {
            ExecutionQuery::Submitted(submitted) => {
                self.require_target_host(&submitted.assignment.host_id)
            }
            ExecutionQuery::Known(identity) => self.require_target_host(&identity.host_id),
        }
    }

    fn call_wait(
        &self,
        operation: Operation,
        key: IdempotencyKey,
        identity: ExecutionIdentity,
        max_wait: BoundedMillis,
    ) -> ExecutorResult<WaitReceipt> {
        match self.call_wait_effect(operation, key, identity, max_wait)? {
            Effect::Confirmed(receipt) => Ok(receipt),
            Effect::Uncertain(uncertain) => Err(ExecutorError::TransportLost {
                operation: uncertain.operation,
                detail: uncertain.detail,
            }),
        }
    }

    fn call_wait_effect(
        &self,
        operation: Operation,
        key: IdempotencyKey,
        identity: ExecutionIdentity,
        max_wait: BoundedMillis,
    ) -> ExecutorResult<Effect<WaitReceipt>> {
        let call = self.transport.wait(WaitTransportRequest {
            target: self.target.clone(),
            key: key.clone(),
            identity: identity.clone(),
            max_wait,
        });
        // Earlier termination requests may already have taken effect. A local
        // refusal of a later leg must retain conservative reconciliation.
        let call = match call {
            TransportCall::NotStarted(error) if operation != Operation::Wait => {
                TransportCall::LostResponse {
                    detail: error.to_string(),
                }
            }
            call => call,
        };
        let receipt = match call {
            TransportCall::Response(receipt) => receipt,
            TransportCall::NotStarted(error) => return Err(error.into()),
            TransportCall::LostResponse { detail } => {
                return Ok(Effect::Uncertain(Box::new(UncertainEffect {
                    operation,
                    key,
                    reconciliation: ReconciliationTarget::Execution(ExecutionQuery::Known(
                        identity,
                    )),
                    detail,
                })));
            }
        };
        let validation = require_protocol(operation, receipt.protocol_version)
            .and_then(|()| {
                require_equal(
                    operation,
                    &receipt.key,
                    &key,
                    "idempotency key does not match the request",
                )
            })
            .and_then(|()| {
                require_equal(
                    operation,
                    &receipt.identity,
                    &identity,
                    "execution identity does not match the request",
                )
            });
        match validation {
            Ok(()) => Ok(Effect::Confirmed(receipt)),
            Err(error) => Ok(Effect::Uncertain(Box::new(UncertainEffect {
                operation,
                key,
                reconciliation: ReconciliationTarget::Execution(ExecutionQuery::Known(identity)),
                detail: error.to_string(),
            }))),
        }
    }

    fn call_control(
        &self,
        operation: Operation,
        key: IdempotencyKey,
        identity: ExecutionIdentity,
        signal: ControlSignal,
    ) -> ExecutorResult<Effect<ControlReceipt>> {
        let lookup = ControlLookup {
            identity: identity.clone(),
            signal,
            control_key: key.clone(),
        };
        let call = self.transport.control(ControlTransportRequest {
            target: self.target.clone(),
            key: key.clone(),
            identity: identity.clone(),
            signal,
        });
        // Earlier termination requests may already have taken effect. A local
        // refusal of a later leg must retain conservative reconciliation.
        let call = match call {
            TransportCall::NotStarted(error) if operation == Operation::TerminateKill => {
                TransportCall::LostResponse {
                    detail: error.to_string(),
                }
            }
            call => call,
        };
        let receipt = match call {
            TransportCall::Response(receipt) => receipt,
            TransportCall::NotStarted(error) => return Err(error.into()),
            TransportCall::LostResponse { detail } => {
                return Ok(Effect::Uncertain(Box::new(UncertainEffect {
                    operation,
                    key,
                    reconciliation: ReconciliationTarget::Control(lookup),
                    detail,
                })));
            }
        };
        let validation = require_protocol(operation, receipt.protocol_version)
            .and_then(|()| {
                require_equal(
                    operation,
                    &receipt.key,
                    &key,
                    "idempotency key does not match the request",
                )
            })
            .and_then(|()| {
                require_equal(
                    operation,
                    &receipt.identity,
                    &identity,
                    "execution identity does not match the request",
                )
            })
            .and_then(|()| {
                require_equal(
                    operation,
                    &receipt.signal,
                    &signal,
                    "control signal does not match the request",
                )
            });
        match validation {
            Ok(()) => Ok(Effect::Confirmed(receipt)),
            Err(error) => Ok(Effect::Uncertain(Box::new(UncertainEffect {
                operation,
                key,
                reconciliation: ReconciliationTarget::Control(lookup),
                detail: error.to_string(),
            }))),
        }
    }

    fn call_cleanup(&self, request: CleanupRequest) -> ExecutorResult<Effect<CleanupReceipt>> {
        let identity = request.identity;
        let key = request.key;
        let lookup = CleanupLookup {
            identity: identity.clone(),
            workspace_id: identity.workspace_id.clone(),
            cleanup_key: key.clone(),
        };
        let call = self.transport.cleanup(CleanupTransportRequest {
            target: self.target.clone(),
            key: key.clone(),
            identity: identity.clone(),
            workspace_id: identity.workspace_id.clone(),
        });
        let receipt = match call {
            TransportCall::Response(receipt) => receipt,
            TransportCall::NotStarted(error) => return Err(error.into()),
            TransportCall::LostResponse { detail } => {
                return Ok(Effect::Uncertain(Box::new(UncertainEffect {
                    operation: Operation::Cleanup,
                    key,
                    reconciliation: ReconciliationTarget::Cleanup(lookup),
                    detail,
                })));
            }
        };
        let validation = require_protocol(Operation::Cleanup, receipt.protocol_version)
            .and_then(|()| {
                require_equal(
                    Operation::Cleanup,
                    &receipt.key,
                    &key,
                    "idempotency key does not match the request",
                )
            })
            .and_then(|()| {
                require_equal(
                    Operation::Cleanup,
                    &receipt.identity,
                    &identity,
                    "execution identity does not match the request",
                )
            })
            .and_then(|()| {
                require_equal(
                    Operation::Cleanup,
                    &receipt.workspace_id,
                    &identity.workspace_id,
                    "workspace identity does not match the cleanup request",
                )
            });
        Ok(match validation {
            Ok(()) => Effect::Confirmed(receipt),
            Err(error) => Effect::Uncertain(Box::new(UncertainEffect {
                operation: Operation::Cleanup,
                key,
                reconciliation: ReconciliationTarget::Cleanup(lookup),
                detail: error.to_string(),
            })),
        })
    }
}

fn validate_launch_manifest(request: &LaunchRequest) -> ExecutorResult<()> {
    request.staged.manifest.revalidate()?;
    if &request.staged.staged_digest != request.staged.manifest.digest() {
        return Err(ExecutorError::InvalidField {
            field: "staged digest",
            reason: "does not match the immutable input manifest".to_string(),
        });
    }
    request.staged.collection.revalidate_for(
        &request.staged.identity,
        &request.staged.staged_digest,
        request.staged.launch_spec.digest(),
    )?;
    validate_staged_output_declarations(
        &request.staged.manifest,
        request.staged.collection.policy(),
    )?;
    validate_manifest_launch_spec(&request.staged.manifest, &request.staged.launch_spec)
}

pub(super) fn validate_manifest_launch_spec(
    manifest: &InputManifest,
    launch_spec: &LaunchSpec,
) -> ExecutorResult<()> {
    launch_spec.revalidate()?;
    let stdin_entry =
        manifest
            .entry(&launch_spec.stdin)
            .ok_or_else(|| ExecutorError::InvalidField {
                field: "launch stdin",
                reason: "does not name a staged manifest entry".to_string(),
            })?;
    if stdin_entry.purpose() != ManifestPurpose::Prompt || stdin_entry.input_bytes().is_none() {
        return Err(ExecutorError::InvalidField {
            field: "launch stdin",
            reason: "must name the staged Prompt input entry".to_string(),
        });
    }
    for argument in launch_spec.argv.arguments() {
        if let TypedArg::ManifestPath(path) = argument {
            if !manifest.declares(path) {
                return Err(ExecutorError::InvalidField {
                    field: "manifest argv path",
                    reason: format!("'{path}' is not declared by the staged manifest"),
                });
            }
        }
    }
    Ok(())
}

fn validate_launch_receipt(
    submitted: &SubmittedLaunchIdentity,
    receipt: &LaunchReceipt,
) -> ExecutorResult<()> {
    require_protocol(Operation::Launch, receipt.protocol_version)?;
    require_equal(
        Operation::Launch,
        &receipt.key,
        &submitted.launch_key,
        "idempotency key does not match the submission",
    )?;
    let identity = &receipt.identity;
    if identity.pid == 0 || identity.pgid == 0 {
        return Err(ExecutorError::MalformedReceipt {
            operation: Operation::Launch,
            reason: "PID and process-group ID must be nonzero".to_string(),
        });
    }
    require_submitted_identity(Operation::Launch, identity, submitted)
}

fn require_identity_matches_query(
    operation: Operation,
    identity: &ExecutionIdentity,
    query: &ExecutionQuery,
) -> ExecutorResult<()> {
    match query {
        ExecutionQuery::Submitted(submitted) => {
            require_submitted_identity(operation, identity, submitted)
        }
        ExecutionQuery::Known(expected) => require_equal(
            operation,
            identity,
            expected,
            "returned execution identity does not match the query",
        ),
    }
}

fn require_submitted_identity(
    operation: Operation,
    identity: &ExecutionIdentity,
    submitted: &SubmittedLaunchIdentity,
) -> ExecutorResult<()> {
    let matches = identity.host_id == submitted.assignment.host_id
        && identity.run_id == submitted.assignment.run_id
        && identity.assignment_id == submitted.assignment.assignment_id
        && identity.nonce == submitted.assignment.nonce
        && identity.staged_digest == submitted.staged_digest
        && identity.session_id == submitted.session_id
        && identity.workspace_id == submitted.workspace_id
        && identity.launch_spec_digest == submitted.launch_spec_digest
        && identity.collection == submitted.collection
        && identity.launch_key == submitted.launch_key
        && identity.pid != 0
        && identity.pgid != 0;
    if matches {
        Ok(())
    } else {
        Err(ExecutorError::MalformedReceipt {
            operation,
            reason: "execution identity is not bound to the submitted host/run/assignment/nonce/digest/session/workspace/collection authority/launch key"
                .to_string(),
        })
    }
}

fn validate_execution_collection_authority(identity: &ExecutionIdentity) -> ExecutorResult<()> {
    let assignment = AssignmentIdentity::new(
        identity.host_id.clone(),
        identity.run_id.clone(),
        identity.assignment_id.clone(),
        identity.nonce.clone(),
    );
    identity.collection.revalidate_for(
        &assignment,
        &identity.staged_digest,
        &identity.launch_spec_digest,
    )
}

/// Revalidate authenticated local collection bytes through the same boundary as
/// a fresh receipt. Restoring a checkpoint never creates native run evidence.
pub(super) fn restore_collection_receipt(
    identity: &ExecutionIdentity,
    receipt: CollectionReceipt,
) -> ExecutorResult<CollectedResult> {
    validate_receipt_for_identity(identity, &receipt)?;
    let authority = identity.collection_authority();
    if receipt.rejection.is_some() {
        validate_empty_rejection(&receipt)?;
        return Err(ExecutorError::TerminalCollectionRejected(Box::new(receipt)));
    }
    let manifest_digest = receipt.manifest_digest.clone();
    let validated = validate_collection_contents(authority.policy(), receipt).map_err(|error| {
        ExecutorError::CollectionRejected {
            reason: error.to_string(),
        }
    })?;
    Ok(CollectedResult {
        identity: identity.clone(),
        patch: validated.patch,
        patch_digest: validated.patch_digest,
        changed_paths: validated.changed_paths,
        outputs: validated.outputs,
        binding: CollectionEvidenceBinding {
            manifest_digest,
            policy_digest: authority.policy_digest().clone(),
            collection_key: authority.collection_key().clone(),
        },
        candidate_evidence_only: true,
    })
}

pub(super) fn validate_terminal_collection_rejection(
    identity: &ExecutionIdentity,
    receipt: &CollectionReceipt,
) -> ExecutorResult<()> {
    validate_receipt_for_identity(identity, receipt)?;
    validate_empty_rejection(receipt)
}

pub(super) fn validate_receipt_for_identity(
    identity: &ExecutionIdentity,
    receipt: &CollectionReceipt,
) -> ExecutorResult<()> {
    validate_execution_collection_authority(identity)?;
    let authority = identity.collection_authority();
    validate_collection_envelope(
        identity,
        authority.policy_digest(),
        authority.collection_key(),
        receipt,
    )
}

fn validate_empty_rejection(receipt: &CollectionReceipt) -> ExecutorResult<()> {
    if receipt.rejection.is_none()
        || !receipt.changed_paths.is_empty()
        || !receipt.outputs.is_empty()
    {
        return Err(ExecutorError::MalformedReceipt {
            operation: Operation::Collect,
            reason: "terminal rejection requires a reason and an empty payload".into(),
        });
    }
    validate_blob("rejected patch", &receipt.patch, 0)
}

#[cfg(target_os = "linux")]
pub(super) fn collection_is_outside_scope(
    identity: &ExecutionIdentity,
    receipt: CollectionReceipt,
) -> ExecutorResult<bool> {
    validate_receipt_for_identity(identity, &receipt)?;
    match validate_collection_contents(identity.collection_authority().policy(), receipt) {
        Ok(_) => Ok(false),
        Err(ExecutorError::ChangedPathOutsideScope(_)) => Ok(true),
        Err(error) => Err(error),
    }
}

struct ValidatedCollection {
    patch: Vec<u8>,
    patch_digest: Digest,
    changed_paths: Vec<LogicalPath>,
    outputs: Vec<CollectedOutput>,
}

fn validate_collection_envelope(
    expected_identity: &ExecutionIdentity,
    policy_digest: &Digest,
    expected_key: &IdempotencyKey,
    receipt: &CollectionReceipt,
) -> ExecutorResult<()> {
    require_protocol(Operation::Collect, receipt.protocol_version)?;
    require_equal(
        Operation::Collect,
        &receipt.key,
        expected_key,
        "idempotency key does not match the request",
    )?;
    require_equal(
        Operation::Collect,
        &receipt.identity,
        expected_identity,
        "execution identity does not match the request",
    )?;
    require_equal(
        Operation::Collect,
        &receipt.policy_digest,
        policy_digest,
        "output policy digest does not match the request",
    )?;
    let expected_manifest_digest = receipt.expected_manifest_digest();
    require_equal(
        Operation::Collect,
        &receipt.manifest_digest,
        &expected_manifest_digest,
        "collection manifest digest does not bind the complete receipt",
    )?;
    Ok(())
}

fn validate_collection_contents(
    policy: &OutputPolicy,
    receipt: CollectionReceipt,
) -> ExecutorResult<ValidatedCollection> {
    validate_blob("patch", &receipt.patch, policy.patch_max_bytes)?;
    if receipt.changed_paths.len() > policy.changed_paths_max {
        return Err(ExecutorError::LimitExceeded {
            what: "changed path count",
            limit: policy.changed_paths_max as u64,
        });
    }
    let mut changed_paths = Vec::with_capacity(receipt.changed_paths.len());
    for raw_path in receipt.changed_paths {
        changed_paths.push(LogicalPath::new(raw_path)?);
    }
    require_sorted_unique("changed path", &changed_paths)?;
    let patch_paths = parse_patch_paths(&receipt.patch.bytes)?;
    require_equal(
        Operation::Collect,
        &patch_paths,
        &changed_paths,
        "patch header paths do not exactly match changed_paths",
    )?;

    if receipt.outputs.len() > policy.declared_outputs.len() {
        return Err(ExecutorError::LimitExceeded {
            what: "collected output count",
            limit: policy.declared_outputs.len() as u64,
        });
    }
    let mut outputs = Vec::with_capacity(receipt.outputs.len());
    let mut output_paths = Vec::with_capacity(receipt.outputs.len());
    let mut aggregate = 0_u64;
    for envelope in receipt.outputs {
        let path = LogicalPath::new(envelope.path)?;
        let declaration = policy
            .declared_outputs
            .iter()
            .find(|declared| declared.path == path)
            .ok_or_else(|| ExecutorError::UndeclaredOutput(path.to_string()))?;
        if envelope.media_type != declaration.media_type {
            return Err(ExecutorError::MalformedReceipt {
                operation: Operation::Collect,
                reason: format!("media type for '{path}' does not match its declaration"),
            });
        }
        validate_blob(path.as_str(), &envelope.blob, declaration.max_bytes)?;
        aggregate = aggregate.checked_add(envelope.blob.declared_size).ok_or(
            ExecutorError::LimitExceeded {
                what: "collected output aggregate bytes",
                limit: policy.output_aggregate_max_bytes,
            },
        )?;
        if aggregate > policy.output_aggregate_max_bytes {
            return Err(ExecutorError::LimitExceeded {
                what: "collected output aggregate bytes",
                limit: policy.output_aggregate_max_bytes,
            });
        }
        output_paths.push(path.clone());
        outputs.push(CollectedOutput {
            path,
            media_type: envelope.media_type,
            bytes: envelope.blob.bytes,
            digest: envelope.blob.digest,
        });
    }
    require_sorted_unique("collected output path", &output_paths)?;
    if let Some(path) = changed_paths.iter().find(|path| {
        !policy
            .assignment_scopes
            .iter()
            .any(|scope| path.is_within(scope))
    }) {
        return Err(ExecutorError::ChangedPathOutsideScope(path.to_string()));
    }
    Ok(ValidatedCollection {
        patch: receipt.patch.bytes,
        patch_digest: receipt.patch.digest,
        changed_paths,
        outputs,
    })
}

#[derive(Debug)]
struct PatchBlock {
    path: LogicalPath,
    old_header: Option<String>,
    new_header: Option<String>,
}

pub(super) fn parse_patch_paths(bytes: &[u8]) -> ExecutorResult<Vec<LogicalPath>> {
    if bytes.contains(&0) {
        return Err(malformed_patch("contains NUL"));
    }
    let text = std::str::from_utf8(bytes).map_err(|_| malformed_patch("is not UTF-8"))?;
    let mut paths = Vec::new();
    let mut current: Option<PatchBlock> = None;
    for line in text.lines() {
        if let Some(header) = line.strip_prefix("diff --git ") {
            if let Some(block) = current.take() {
                finish_patch_block(block, &mut paths)?;
            }
            if header.contains('"') || header.contains('\\') || header.contains('\t') {
                return Err(malformed_patch("uses quoted or escaped diff paths"));
            }
            let mut parts = header.split(' ');
            let old = parts
                .next()
                .ok_or_else(|| malformed_patch("has a missing old path"))?;
            let new = parts
                .next()
                .ok_or_else(|| malformed_patch("has a missing new path"))?;
            if parts.next().is_some() {
                return Err(malformed_patch("has extra diff header fields"));
            }
            let old = old
                .strip_prefix("a/")
                .ok_or_else(|| malformed_patch("old path lacks the a/ namespace"))?;
            let new = new
                .strip_prefix("b/")
                .ok_or_else(|| malformed_patch("new path lacks the b/ namespace"))?;
            let old_path = LogicalPath::new(old.to_string())?;
            let new_path = LogicalPath::new(new.to_string())?;
            if old_path != new_path {
                return Err(malformed_patch("rename/copy path changes are unsupported"));
            }
            current = Some(PatchBlock {
                path: old_path,
                old_header: None,
                new_header: None,
            });
        } else if let Some(path) = line.strip_prefix("--- ") {
            let block = current
                .as_mut()
                .ok_or_else(|| malformed_patch("old header precedes diff header"))?;
            if block.old_header.replace(path.to_string()).is_some() {
                return Err(malformed_patch("contains duplicate old headers"));
            }
        } else if let Some(path) = line.strip_prefix("+++ ") {
            let block = current
                .as_mut()
                .ok_or_else(|| malformed_patch("new header precedes diff header"))?;
            if block.new_header.replace(path.to_string()).is_some() {
                return Err(malformed_patch("contains duplicate new headers"));
            }
        } else if line.starts_with("rename ")
            || line.starts_with("copy ")
            || line.starts_with("Binary files ")
            || line == "GIT binary patch"
            || line.starts_with("diff --")
        {
            return Err(malformed_patch("contains an unsupported patch header"));
        } else if current.is_none() && !line.is_empty() {
            return Err(malformed_patch(
                "contains content before the first diff header",
            ));
        }
    }
    if let Some(block) = current {
        finish_patch_block(block, &mut paths)?;
    }
    require_sorted_unique("patch path", &paths)?;
    Ok(paths)
}

fn finish_patch_block(block: PatchBlock, paths: &mut Vec<LogicalPath>) -> ExecutorResult<()> {
    let old = block
        .old_header
        .ok_or_else(|| malformed_patch("is missing its old file header"))?;
    let new = block
        .new_header
        .ok_or_else(|| malformed_patch("is missing its new file header"))?;
    let expected_old = format!("a/{}", block.path);
    let expected_new = format!("b/{}", block.path);
    let old_is_null = old == "/dev/null";
    let new_is_null = new == "/dev/null";
    if old_is_null && new_is_null {
        return Err(malformed_patch("uses /dev/null on both sides"));
    }
    if (!old_is_null && old != expected_old) || (!new_is_null && new != expected_new) {
        return Err(malformed_patch(
            "file headers do not match the namespaced diff header",
        ));
    }
    if old.contains('"')
        || old.contains('\\')
        || old.contains('\t')
        || new.contains('"')
        || new.contains('\\')
        || new.contains('\t')
    {
        return Err(malformed_patch(
            "uses unsafe quoted or escaped file headers",
        ));
    }
    paths.push(block.path);
    Ok(())
}

fn malformed_patch(reason: impl Into<String>) -> ExecutorError {
    ExecutorError::MalformedReceipt {
        operation: Operation::Collect,
        reason: format!("malformed patch: {}", reason.into()),
    }
}

fn validate_blob(object: &str, blob: &CollectedBlob, max_bytes: u64) -> ExecutorResult<()> {
    if blob.declared_size != blob.bytes.len() as u64 {
        return Err(ExecutorError::MalformedReceipt {
            operation: Operation::Collect,
            reason: format!("declared size for '{object}' does not match its bytes"),
        });
    }
    if blob.declared_size > max_bytes {
        return Err(ExecutorError::LimitExceeded {
            what: "collected object bytes",
            limit: max_bytes,
        });
    }
    if Digest::for_bytes(&blob.bytes) != blob.digest {
        return Err(ExecutorError::ChecksumMismatch {
            object: object.to_string(),
        });
    }
    Ok(())
}

fn require_sorted_unique(what: &'static str, paths: &[LogicalPath]) -> ExecutorResult<()> {
    for pair in paths.windows(2) {
        if pair[0] >= pair[1] {
            return Err(ExecutorError::MalformedReceipt {
                operation: Operation::Collect,
                reason: format!("{what} manifest must be sorted and unique"),
            });
        }
    }
    Ok(())
}

fn require_protocol(operation: Operation, version: u32) -> ExecutorResult<()> {
    if version == EXECUTOR_PROTOCOL_VERSION {
        Ok(())
    } else {
        Err(ExecutorError::MalformedReceipt {
            operation,
            reason: format!(
                "protocol version {version} does not match {EXECUTOR_PROTOCOL_VERSION}"
            ),
        })
    }
}

fn require_equal<T: PartialEq>(
    operation: Operation,
    actual: &T,
    expected: &T,
    reason: &'static str,
) -> ExecutorResult<()> {
    if actual == expected {
        Ok(())
    } else {
        Err(ExecutorError::MalformedReceipt {
            operation,
            reason: reason.to_string(),
        })
    }
}
