# Pantheon Management Charter

**Current edition · 25 November 2026.** This edition incorporates David’s §780 decision into the signed 20 November N-02 text. The 28 November supervision decision supersedes the 19 November cycle clarification on automatic cycle pauses. The 29 November proportionate Charter and failure-containment amendment also applies. [Binding cycle clarification](STEP4/CHARTER-CLARIFICATION-CYCLE-2026-11-19.md) · [§780 decision](STEP4/CHARTER-DECISION-2026-11-25-S780.md)

**Gate 1 application of §782.** For candidate `0f08d7c`, David accepted M1 and M2 on the repaired candidate, all five M3 restart boundaries and all three M4 outcomes on the predecessor, and Claude’s review of the intervening source changes. This satisfies §782 for this candidate. The general candidate-cycle rule continues to apply. Gate 1 passes by Charter-owner decision, Gate 2 retains its independent PASS, and native PowerMac G5 qualification may begin. [Owner’s closure record](STEP4/GATE1-CLOSURE-2026-11-25.md)

4 November 2026 — authoritative consolidated Charter, updated for David’s approved 12–13 November decisions

**APPROVED AND ENACTED 4 NOVEMBER 2026.** David approved the final direction and authorised this faithful consolidation in [the retained owner instruction](../01-Primary-Sources/OWNER-APPROVAL-4-NOV-2026.txt). This document supersedes the 26 October Charter as current policy; that baseline remains unchanged historical evidence. Enactment is documentary authority, not proof of product implementation, source-gate acceptance, native qualification or SMB success.

Pantheon's management layer is reorganised around one owner per decision: the model owns scientific judgement; Pantheon owns execution integrity, evidence validation and recovery, and reports resource usage. Nothing else may veto the model.

## Why this charter exists

RC584 rev 3 passed every contract check and still could not finish an investigation. On 26 Oct, in the live SMB run, the model asked for target evidence. Pantheon's own review agreed it was justified, then refused it four times in 2 h 14 min ("still locally\_resolvable=YES. Do not request external evidence yet"). No acquisition was made, and 53% of the model's output went into procedural tools.

The gate audit of rev 3 explains why:

| Measure | Rev 3 |
| --- | --- |
| Places Pantheon can refuse a model call | 1,169 (742 distinct codes) |
| Judgement gates + host bookkeeping imposed on the model | 160, a floor (sampled misclassification: 6%, all under-counting) |
| Refusal sites that only police the scientific-process records | \~372 |
| Gates that can block the single decision "acquire" | 30 |
| Coupling points between that layer and the rest | 48, of which \~26 force coordinated change |
| Kinds of closure obligation needed before a conclusion is accepted | 33, all defined on process records |

The safeguards themselves were not the mistake. The mistake was letting each new safeguard become an independent decision-maker. Repairing the gates one at a time would need dozens of coordinated changes, so this charter replaces the decision layer instead. The sound components beneath it are kept.

## The principles

These bind every later section. Where anything below seems to conflict with them, the principles win.

1. **One owner per decision.** The model owns scientific judgement. Pantheon owns execution integrity, evidence validation and recovery, and reports resource usage. Nothing else gets an independent veto.
2. **Scientific records are information, not permission.** Hypotheses, gaps, frontier and reconciliation remain useful. Their absence, age or incomplete procedural status cannot on its own prevent an otherwise authorised acquisition, experiment or evidence-backed scientific finding. Only the explicitly bounded assignment-accounting check in A6 may withhold an unqualified claim that the commissioned investigation is complete; it may not require a particular scientific record, method or sequence.
3. **Progress supervision observes rather than commands.** It can identify suspected repetition, communicate the evidence and escalate to the user. It must not become another mechanism for forcing the model through a particular scientific workflow.

**Fourth principle (added 26 Oct, David and ChatGPT): the model owns the science; Pantheon owns continuity and accountability.** Pantheon remembers the investigation's objective, what the model said it would do next and the evidence it said it needs. It may remind the model when its behaviour departs from its own stated plan, ask for an account and escalate persistent, *unexplained* drift to the user. It may challenge the model for departing from the model's own plan. It may never require the model to obtain permission to change that plan, and never turns a reminder into an approval requirement, a mandatory record or a veto.

## Who owns each decision

Every decision in an investigation has exactly one owner. Pantheon's role is execution and integrity, never a second opinion on the science.

| Decision | Owner | Pantheon's role |
| --- | --- | --- |
| What to investigate next | the model | Runs the tools safely; records what the model says it is doing |
| Whether local evidence is exhausted | the model | None. It is not judged by the host |
| Whether target evidence is needed | the model | Compiles a safe packet from the model's stated need, tracks the dependency, takes results in and preserves provenance. When the model issues an acquisition, the run waits for its return (owner decision, 4 December 2026: automatic acquisition waiting takes precedence over autonomous continuation; extended to user tests and Pharos requests, 16 December 2026, see *Outstanding requests wait* below). A user message sent while waiting is kept and given to the model when the results return |
| What a piece of evidence means | the model | Keeps the interpretation as a record; validates that the evidence it cites exists and is authentic |
| Whether to state a scientific finding, and what it means | the model | Validates cited evidence and its admissible role; discloses unresolved questions. The existing conclusion owner also applies A6 to any claim that the commissioned assignment is complete. Only the user may waive or reduce an explicit user requirement |
| Whether evidence is authentic and admissible | Pantheon (ledger) | Validation, proofs, append-only history, as today |
| Whether an action is safe to run, and where | Pantheon (capability safety) | Allowed tools, target safety, no destructive actions without the user |
| Recovery after a crash or restart | Pantheon (durability) | Resumes exactly where the run stood; nothing re-decided |
| Time, cost and turn usage | The user | Pantheon observes and reports usage; it does not enforce spending, time or turn limits |
| Stop, pause, resume, redirect | The user retains ultimate authority | Pantheon obeys and records. The single conductor may initiate a recoverable pause only under the explicitly approved A5 supervision conditions; this creates no seventh authority, independent supervisor veto or broader right to interrupt scientific work. |

A conclusion check that fails because cited evidence is invalid is integrity, and stays. A check that fails because a procedure was not followed is a veto, and goes.

## Pantheon's authorities (closed list)

Pantheon holds exactly six authorities. A refusal is lawful only if it comes from one of them; anything else is advice, not a refusal.

| # | Authority | May refuse when | Existing component |
| --- | --- | --- | --- |
| A1 | Input validity | Arguments are malformed: wrong type, unknown or unissued id, path outside the workspace, size limit | Tool boundary checks (\~650 sites today) |
| A2 | Evidence integrity | Cited evidence is missing, invalid, tampered with or foreign; history would be rewritten | Evidence ledger |
| A3 | Execution safety | A tool or packet would act unsafely: disallowed tool, destructive or irreversible action, credentials, private network | Capability safety, acquisition safety policy |
| A4 | Durability and recovery | A write cannot be made durable, or state is mid-recovery | Stage16 transaction and lineage cores |
| A5 | User authority | The user has paused or stopped, or must decide under the explicitly approved recoverable intervention conditions below | Liveness / ACTION NEEDED |
| A6 | Conclusion integrity and bounded assignment accounting | Citations fail A2 or their declared role; unresolved questions are not disclosed; or an unqualified assignment-completion claim conflicts with one of the three objective conditions defined below | Existing conclusion owner; no separate scientific manager |

The progress supervisor is **not** an authority. It holds no refusal power (see Progress supervision).

**A6 has a deliberately narrow contract.** Scientific findings, commissioned-assignment coverage and execution lifecycle are distinct. A valid bounded finding may be recorded while the assignment remains unfinished; an intermediate finding does not itself terminate the run.

For any finding, A6 checks citation identity, authenticity, currentness and admissibility for the declared role and scope, and disclosure of relevant unresolved limitations. An intermediate finding requires no exhaustive inventory of all unresolved work. Sufficiency and interpretation remain the model's responsibility.

For an unqualified claim that the commissioned assignment is complete, A6 may additionally withhold that designation only when:

1. an explicit user-required deliverable has no attributable result, demonstrated successful-alternative fulfilment under the rule below, or authenticated user-authorised scope change;
2. The model explicitly acknowledges an unresolved question within the scope it nevertheless claims to have exhaustively completed; or
3. a claimed performed action, evidence coverage or result is contradicted by its canonical owner's retained facts.

# Owner-approved A6 amendment — 12 November 2026

This is an approved narrow amendment to A6 conditions 2 and 3 and its ordinary-account provision, superseding conflicting language. A6 condition 1 remains independently enforceable only against explicit user-required deliverables recorded by the commission and requirement owners, attributable retained results, demonstrated successful alternatives, and authenticated user-authorised scope changes. No new interpretation of unstructured commission prose is authorised.

For conditions 2 and 3, Pantheon acts on the model's explicitly structured statements: the conclusion's declared outcome; its citations and their roles; its stated evidence scope; listed unresolved questions with explicitly established assignment scope; and optional structured declarations about actions, coverage or results. Pantheon checks the factual assertions in these statements against the canonical owners' retained records. For these conditions, “explicit retained statements” means these structured assertions. Ordinary prose remains durably preserved.

If factual authority needed to establish a requested completion designation is missing or uncertain, disclose the uncertainty and return the existing NOT_PROVEN designation, naming the missing dependency. Uncertainty about unrelated or optional information does not by itself justify withholding. Unknown authority must never become proof of success, failure or contradiction. Omitting an optional declaration does not by itself justify withholding.

The model's ordinary scientific prose is kept verbatim. It is not machine-classified, and it is not used on its own to withhold completion. Pantheon's independently established factual account is shown alongside that prose. It covers execution outcomes, search and observation boundaries, unexamined material, user-test results and limitations. Unexamined prose is never represented as machine-verified.

A completion designation records the model's declared outcome and the checks Pantheon has established. It does not certify scientific correctness. Keep existing F07 commission accounting and independently accepted F08 mechanisms; remove obsolete prose-verification expectations and qualify only the remaining affected contract.


**Commissioned avenues and successful alternatives.** Preserve four distinct dispositions: (1) evidence-supported positive or negative scientific resolution; (2) honest inconclusive investigation with unresolved limitations disclosed; (3) a demonstrated alternative solution fulfilling the commissioned objective; and (4) explicit user-authorised scope change. Honest inconclusive findings remain valid without an unqualified claim that the original objective was fulfilled.

For SMB, retain the commission to restore networking to the Community Build and 10A96 as an important potential avenue; retain A5's target identity separately from Charter authority A5. The model may establish 10A96's unsuitability through supported investigation and reasoning; a negative scientific result can satisfy the avenue-investigation requirement. A cursory assertion of irrelevance cannot silently erase that requirement. Pantheon may check attributable reasoning/support references, evidence identity, provenance, admissibility, scope and contradictions with canonical facts. It may not grade scientific persuasiveness, prescribe experiments or demand a minimum evidence count.

If another method demonstrably restores the required SMB functionality within the commissioned scope, remaining 10A96 investigation may be marked SUPERSEDED for that objective. Retain the demonstrated outcome, scope and supersession relationship without implying that 10A96 was investigated or proven unsuitable. A promising but unverified alternative is insufficient. This exception does not silently cancel an independent explicit deliverable unrelated to fulfilment of that objective. Optional status labels are representations of these facts, never compulsory rituals.

Pantheon assembles this account from retained facts and the model's ordinary scientific account. No separate avenue inventory, notebook entry, status label, prescribed form or per-avenue closure procedure is required. The host supplies identifiers, history and relationships it already holds. It acts on explicit retained statements and owner facts; it does not infer scientific relevance or correctness from an optional record's status.

The model decides scientific relevance, interpretation, method and whether model-proposed work is superseded. A revised judgement and its stated basis are retained and disclosed. Unless it contradicts an objective fact above or attempts to waive an explicit user requirement, scientific disagreement is advisory and cannot withhold completion. A broad request for exhaustive or accurate work does not authorise Pantheon to invent compulsory experiments, judge whether enough experiments were run, or determine whether every conceivable avenue was discovered.

The user may explicitly accept reduced scope containing named OPEN or BLOCKED work. The original scope, excluded work, user decision and unresolved scientific status remain retained. The outcome is identified as user-accepted with limitations, never as exhaustive completion of the original assignment. Silence is not acceptance.

A challenge identifies all independently determinable discrepancies together, their retained factual basis, and any actually supported recovery route or missing dependency. It preserves valid findings and leaves authorised scientific actions available. Unchanged repeated failures use only the existing mechanical supervision pathway; a host defect is not scientific stagnation. A required user decision uses A5's recoverable user-action mechanism. The host must not create an unbounded closure-negotiation loop.

**"Supports" is not "exists" (26 Oct).** Each cited item must be admissible for the role the model cites it in, using the ledger's existing verification policies. For example:

- a bounded-negative authority supports only a bounded negative statement;
- a capability or control-plane record is never scientific verification;
- an offline construction artifact is not an observation of the target.

This is a type check on each citation. Sufficiency stays the model's call.

**Citation roles and bounded negative findings (4 November amendment).** SHOWS cites an observation for what it actually demonstrates within its scope; BOUNDS_ABSENCE cites a negative result only within the verified search, experiment, sensitivity and freshness bounds; EXISTS establishes existence only, not contents or scientific support. A bounded negative finding may rely on valid BOUNDS_ABSENCE evidence without a mandatory SHOWS citation. No outcome label, including CANNOT BE DONE, turns bounded absence into unrestricted impossibility. The finding must state its supported scope. Unsupported broader wording is corrected or withheld while the supported bounded finding remains recordable. Operational failures, missing permission, unavailable tools and incomplete searches are limitations, not evidence of scientific absence. These checks concern declared citation role and scope, not whether the model's scientific argument is persuasive.

Adding an authority, or widening what one may refuse, needs David's explicit approval. The ownership guard enforces this in the qualification suite.

## Scientific records: information, not permission

The model keeps its notebook; Pantheon stores and shows it. Notebook form, completeness and procedural status confer no permission and impose no veto. The only assignment-accounting exception is the objective, record-format-independent check defined in A6.

- **Kept as optional records:** framework, hypothesis contracts, evidence gaps and open questions, strategic frontier, evidence interpretations, experiment records, reconciliation notes, resolution-channel reviews.
- **What Pantheon still does with them:** validates their input (A1) and the evidence they cite (A2), stores them durably (A4), and shows them in the working state and to the user.
- **What it no longer does:** refuse an acquisition, scientific finding, gap resolution or other scientific action because a record is absent, stale, unreconciled or procedurally incomplete. It no longer mints successor gaps, requires channel reviews, requires reconciliation before breadth, or requires new substantive evidence beyond a baseline. A6 may use retained facts solely for its explicit assignment-accounting conditions; it may not turn record status into a scientific prerequisite.
- **Acquisition is anchored to a stated need, not a gap state.** A request carries the model's question, rationale and what it expects to learn. It may cite a gap or hypothesis for traceability, but the citation is information.
- **Bookkeeping moves into the host.** Wherever the host can mint, link, normalise or re-supply a value it already holds, it does so and never refuses the model for it.

The model is told about these records in the tool contract as aids, without prescribed sequences.

**Lightweight scientific continuity (4 November amendment).** The original commission, authenticated changes, explicit user requirements, complete returned model responses, tool results and scientific records remain durable under their existing canonical owners. A compact, optional working brief helps the model retain its current hypotheses, findings, contradictions, unanswered questions and intended direction; it is not a second scientific authority. Existing recorded unresolved questions, significant recorded contradictions and outstanding dependencies remain retrievable from durable originals independently of the latest brief. No scientific action requires updating the brief first.

Ordinary turn preparation consumes bounded working state and relevant committed changes, not the complete accumulated evidence history. Specific history remains accessible through efficient, bounded retrieval. Navigation projections and summaries are disposable aids; they do not grant evidence validity, permissions, effect completion or scientific conclusions. Recovery and necessary integrity validation preserve their guarantees. Missing or uncertain freshness is disclosed, never represented as current exhaustive coverage.

An operational obstacle retains its actual diagnostic, affected evidence or action, current authority and any supported recovery route. Pantheon may supply this information and remind the model of its own unresolved intent. It must not fabricate a recovery capability, grant consent or convert failure to execute into scientific absence. Waiting on an acquisition or user action blocks dependent work; independent authorised scientific work remains available where safe, except while an issued acquisition, user test or Pharos request is outstanding (owner decisions, 4 December 2026, confirmed 15 December; extended 16 December).

## Progress supervision

The single conductor supervises observable execution, retained changes and the model's own attributable intentions. It does not judge scientific merit, require STRONG progress, choose experiments, refuse scientific tools or silently terminate an investigation. An unchanged hypothesis or lack of a completed finding is not a pause condition.

**Renewable runway.** Every 30 eligible completed model decisions is an automatic continuity/checkpoint boundary, not a lifetime limit or permission renewal. Checkpoint the original commission and authorised revisions, optional working brief and retrieval references, relevant scientific revision identities, outstanding questions/evidence needs/dependencies, pending or unassimilated results, repetition signals, intervention state and actual execution/accounting state. Preserve these through compaction and ordinary restarts. Compaction is performed when needed; no mandatory paid summarisation. Boundaries at 29→30→31 and every subsequent multiple of 30 neither reset accounting nor clear episodes. Waits, host-only recovery, transport retries and running tools are not model decisions. Several calls in one model decision are one opportunity.

**Host completion consistency comes first.** Before the next ordinary paid model/provider request after an accepted terminal receipt, reconcile the existing conclusion/assignment/lifecycle owners. Publish terminal execution when accepted; return a truthful nonterminal finding with the actual named unmet requirement when legitimately incomplete. If these owners contradict one another or an effect is uncertain, use existing host recovery and, if unresolved, a recoverable host-defect pause. Do not report terminal success and then demand more scientific record-writing to satisfy a hidden completion condition. This immediate reconciliation does not wait for any supervision threshold and does not attribute the host's contradiction to the model.

**Narrow fast signals, provisional defaults:**

- Deterministic repeated failure (detector A1, not Charter authority A1): notify at three qualifying decisions within ten eligible decisions; pause at six within that window, only with unchanged relevant inputs/preconditions, the same established failure, a delivered warning and subsequent recurrence. Corrected calls, changed prerequisites, legitimate independent experiments, transient failures, unknown equivalence and host-caused obstruction do not qualify.
- Repeated operational pattern (detector A2, not Charter authority A2): periods of two to four operations in the bounded 64-entry ring; notify after three complete repeated circuits; advisory only, never a pause.
- Literal absence of externally inspectable output is a factual input to the non-blocking 30/45 enquiry, not a separate 25/35 pause ladder. Ordinary attributable prose, negative results and interpretations count as output but do not erase an independently established recurring issue.
- Plateau observations feed the same non-blocking 30/45 enquiry. No separate 40-decision notice or duplicate inactivity ladder is required.


**Unattended stagnation safeguard.** To protect against runaway expenditure when Pantheon is left unattended, the supervisor counts consecutive eligible model decisions in which nothing new entered the investigation. Something new is any of: a tool result not seen in the recent decision history, judged by the tool, its arguments and its result content with only host administrative fields excluded; a committed scientific-record change; new import content or breadth development; or a new outward request. A decision exempt under existing rules is not counted. A decision whose novelty cannot be determined is neither counted nor treated as new. Anything new resets the count.

At 30 and 45 the existing advisory enquiry and challenge are delivered. At 60 a final warning states the factual condition and that the investigation will pause for owner review after five more decisions with nothing new. At 65, if every condition still holds and each notice was delivered, the investigation pauses with reason TRAJECTORY. The pause is recoverable, terminates and refuses nothing, and is not a host defect. Owner Resume starts a fresh count.

This safeguard detects observable stagnation only. It does not assess scientific merit, interpret the model's prose, or detect activity that produces novel but unproductive results; recent history is bounded, so long cycles may go undetected. Its errors must fall on the side of not pausing. A pause raised while anything new was entering the investigation is a defect.

This amends the 28/29 November supervision decision only to this extent. All other supervision remains advisory except A1. The 13 November resource policy is unchanged.

**Broad enquiry at thirty.** After 30 counted eligible decisions in which nothing new entered the investigation, deliver a factual, non-blocking enquiry even without a proven loop. Describe observed activity and uncertainty and ask what the model is working towards; no record tool, answer format or permission is required. Absence of a corpus update does not prove scientific inactivity. This broad observation does not itself authorise a pause.

At nominal 45 the supervisor may challenge where the concern persists. Enquiry and challenge are non-blocking; the unattended stagnation safeguard may later warn and pause under its stated conditions. Ordinary model prose is preserved but is not interpreted by supervision and cannot defeat an established A1 failure.

| Episode state | Transition and action |
| --- | --- |
| OBSERVING / TRACKING | Retain compact scientific-state/activity changes. Broad non-blocking enquiry at 30 eligible decisions without visible development, even without a known loop. Link a concrete issue if established. Host recovery and narrow fast signals may act earlier. |
| ENQUIRY delivered | Identify the issue and actual intervening changes without prescribing a reply format. At 45 counted decisions with a persistent concern, deliver a challenge; it remains advisory. |
| CHALLENGE delivered | Advisory; at 60 counted decisions deliver the unattended stagnation final warning if the concern persists. |
| HOST RECOVERY | Reconcile the existing owners; continue safely isolated independent work where possible. No model-stagnation attribution. |
| PAUSED | A1 or the unattended stagnation safeguard. Stop new model decisions at a safe boundary, with evidence-specific ACTION NEEDED. User resume starts fresh enforcement; retain old evidence and require new recurrence and warnings before re-pausing. |
| RESOLVED / SUPERSEDED | Retain the relevant owner correction or changed scope/question/plan. A later recurrence starts a linked new episode, not a stale immediate pause. |

The nominal enquiry and challenge points are 30/45 only under continuous eligibility and prompt delivery. The broad enquiry observes eligible model decisions without requiring a known issue. A new result key, committed scientific-state change, new import or breadth development, or a new outward request starts a fresh broad interval; no broad-window reset clears an unrelated unresolved issue episode. For escalation attributed to a specific issue, count decisions that recur on it or offer an established opportunity to act on its outstanding intention, not arbitrary unrelated work. Unknown scientific development is disclosed and cannot support an inactivity pause. A delivered final warning receives five further counted decisions before a trajectory pause. Waiting, host recovery and unresolved execution do not age the clock. Returning to an unresolved old issue resumes its retained phase. Do not pause while a live independent operation still requires settlement.


No particular record API or response format is compulsory. RESPONDED is distinct from EXECUTED. Coalesce notices and retain only one lifecycle decision owner; overlapping guards cannot bypass one another's false-positive protections. Every warning, delivery receipt, response, state transition and pause is auditable.

**Bounded implementation.** Reuse existing owner metadata, a bounded recent-event ring and a small checkpointed active-issue projection, with linked durable history. Read changes and directly needed records. Do not load/hash the full corpus each decision, create a second scientific ledger or silently evict an unresolved issue to manufacture a clean slate. Unknown/overflow conditions remain explicit and advisory until reconstructed safely.

**Resource policy.** No default or desired monetary ceiling, turn cap or time cap is imposed. Accurate usage/cost accounting and explicit disclosure of unknown costs remain. Observe and report resource usage; do not enforce monetary, time or turn limits. Hard monetary reservation, provider-side financial guarantees and financially bounded unattended operation are not release prerequisites. There is no guaranteed maximum spend. Supervisory thresholds are not spending limits.

## Investigation management: intent-to-action continuity

This is part of the supervisor, not an authority and not a new controller. It holds the model to its *own* stated plan. It never refuses an action, and never requires a record before acquiring, experimenting or concluding.

**Commitments come from the model's own words only:**

- an evidence need the model recorded (a resolution-channel review selecting the target route; a gap marked as needing the target);
- a next step the model declares with the optional `binary_lab_note_direction`.

If the model has stated no commitment, no commitment is invented; factual execution issues remain independently observable. Pantheon also recognises structured commitments that existing tools already produce, so `note_direction` is a convenience and never a step in the model's process.

**How a commitment changes:**

| Event | Meaning |
| --- | --- |
| Fulfil | The step happened: an admitted request, an experiment, a conclusion. |
| Work toward it | Engagement, a fresh window. This includes a *failed* attempt: a refused packet, a harness build. |
| A reason (`note_direction`) | Settles the reminder. Pantheon records it and never grades it. |
| Change or drop | No permission needed. |

**One shared ladder (C = 30, W = 15).** At 30 eligible opportunities, remind the model of its own unfulfilled intention within the scientific-development enquiry. At 45 compare the response with subsequent activity. Intent commitments are continuity aids: they never produce a final warning or a pause. Intent reminders never pause, and there are no duplicate warnings for the same concern. A reason or change of plan can settle the reminder without erasing a separate established owner contradiction.

**Ignored is narrow:** the relevant message was delivered, the full subsequent eligible opportunities occurred, and no fulfilment, work toward the intention, attributable reason or change of plan was observed. Ambiguous potentially responsive prose is not silently counted as ignored. An ignored reminder alone does not bypass the full pause safeguards.

**What never counts as ignoring:**

- **Waiting:** decisions spent waiting on an acquisition, a user test or any dependency never age a commitment.
- **Uncompleted commitments:** these are normal during complex work. Only an ignored intervention escalates.
- **Repeated deferral with reasons:** recorded; it is never a pause.

Ordinary attributable prose is a permitted response and can explain or change a plan without a record tool. Preserve the original words; where interpretation is uncertain, do not claim the reminder was ignored. A response is not proof of execution, and settling a reminder does not erase a separate recurring execution issue. These reminders and A1/A2 supervision share one supervisor and coalesce notices; neither supplies scientific-merit authority.

## What is removed

Everything whose only job is to veto the model's decisions or make it do the host's bookkeeping. Every item is located in the gate audit and the coupling map.

| Removed | Where it lives today | Replaced by |
| --- | --- | --- |
| Acquisition admission chain: locality fence, successor-gap ritual, channel-review requirement and staleness, breadth-required, sibling-gap rule, local-work-remains, semantic-cycle block | Binary Lab manager admission and preflight; intent layer; orchestrator breadth rules (\~30 judgement gates) | A3 safety + A1 validity on a request carrying the model's stated need |
| The 33-obligation closure rule and its augmentation | Orchestrator causal closure and exhaustion accounting; manager's augmented closure and terminal state | A6 conclusion integrity and its explicitly bounded assignment accounting; no procedural closure obligations |
| "Process work counts as work" in liveness: pending reconciliation, frontier refresh, breadth refresh, locally resolvable gaps | Manager's independent-runnable-work and recovery facts | Liveness from real pending work only: outstanding acquisitions, user actions, running tools |
| Sequencing and sufficiency gates inside the record tools: reconcile-before-breadth, frontier-before-breadth, new substantive evidence, mandatory verification bases | Orchestrator and manager record functions | Records accepted with A1/A2 checks only |
| Host bookkeeping imposed on the model: minting and binding ids, re-supplying held fields, exact templates, case-only rejections | 89+ sites across emitters | Done by the host |
| Tool-contract text that teaches the ritual | Capability registry and tool descriptions; \~354 refusal-registry rows | Plain descriptions of what each tool does |
| Qualification checks that pin the removed gates | \~51 qualification files, incl. the acquisition admission guard | Acceptance suite (Acceptance) |

Evidence-integrity rules found embedded in the closure code are **moved, not deleted**: withdrawn resolution evidence, contradicted or conflicting verdicts, the audit of returned acquisitions, negative-claim revalidation, committed preflight checks. They re-home under A2 and A6 before the closure code goes. The acquisition safety tool list moves out of the orchestrator into A3.

**Remove the permission rituals, not the engineering quality controls (26 Oct).** The acquisition machinery's technical review stays. Three questions, three owners:

| Question | Owner |
| --- | --- |
| Is this evidence worth acquiring? | the model |
| Will this design obtain the intended evidence? | the model owns scientific adequacy. Pantheon validates technical feasibility and *reports* limitations. |
| Can this packet run safely and reliably, with provenance? | Pantheon |

Pantheon repairs or rejects a technically invalid packet, for example:

- a command that cannot run on PPC 10.6.8;
- a wrong target or path;
- missing output capture;
- a packet that cannot produce its declared artifact.

The acquisition model review becomes optional, started by the model (Q1).

**Technical limits and unverified proposals (D7, owner-approved 12 November).** Size, profile and mapping limits remain technical limits on construction, technical qualification and deployment. They never prevent recording an unverified proposal, plan or specification. Keep that record marked unverified and state the limit it exceeds as a fact. If the model states that a plan is falsified, record it as the model’s fact; Pantheon does not turn it into a host verdict that the capability is “not applicable”.

**Measure twice, cut once.** Before anything is deleted, existing machinery is classified by the responsibility it legitimately serves:

- **Enforcement** (integrity, security, durability, execution safety): kept.
- **Management** (mission, continuity, reminders, escalation): kept.
- **Scientific support** (optional frameworks, hypotheses, review, planning): kept, as optional.
- **Obstruction** (independent vetoes): removed.

Where one site mixes useful information with a veto, the information is kept and the veto goes. The acquisition path has been inventoried this way: 339 refusal sites plus the 17-step program (`ACQUISITION-CHECKS.md`).

## What is kept and reused

The foundation stays. The audit found these components sound and largely independent of the decision layer; each is requalified under the new manager.

| Component | Kept as | Known work |
| --- | --- | --- |
| Evidence ledger | A2, unchanged in role | Performance repairs R-1/R-2; drop its few references to process state |
| Stage16 transaction, lineage and execution cores | A4 and the turn engine | Read two plain values from the new manager instead of the old |
| Acquisition mechanics: packet compile, safe execution, intake, provenance | A3 + execution | Trim the acquisition review/repair pipeline's own gates to A1/A3 |
| Binary Lab analysis tools: static, dyld, kext, external evidence, observation | Unchanged tools | Duplication-audit fixes (bounded readers etc.) |
| Record tools (hypotheses, gaps, frontier, interpretations) | the model's notebook, without veto | Strip sequencing and sufficiency gates |
| Liveness core and ACTION NEEDED | A5 and the supervisor's escalation | Recompute "work remaining" from real pending work |
| Working-state view | Presentation of records and pending work | Show records as information, not obligations |
| IDE: editor, build, terminal, debugger | Unchanged | Durable editor saves (audit item 11) |

Scale, from the audit: the decision layer is roughly 12,500 lines of directly involved functions, in a tree of about 148,500. The target replacement is a few thousand lines.

## Migration rules

The reviewed baseline stays frozen. Implementation occurs in a separate development checkout, connecting the real application pathway early. Development integration is not native G5 qualification or deployment.

1. **Never two owners live.** The selected application pathway has exactly one conductor and one owner per authority. Old and new managers never exercise authority over the same investigation. No production fallback invokes obsolete management.
2. **Preserve before deleting.** Re-home embedded evidence, safety, permission, durability, acquisition, result-delivery and recovery responsibilities under their canonical owners before removing mixed management code. Existing optional scientific tools remain aids without sequencing or sufficiency vetoes.
3. **Integrate in verifiable slices.** Exercise application start/stop/input, provider exchange, tool admission/execution, durable results, recovery, context, acquisition/intake and conclusion as their routes are connected. An unavailable development route must be explicit; isolated component success is not application acceptance.
4. **Clean retirement.** Gate 1 requires obsolete orchestration and competing scientific authorities to be removed from production source and execution paths, including build membership, callbacks, selectors, tool contracts and refusal conditions. Disabled or unreachable obsolete management is insufficient. Retire readers, migrations and fixtures used only for pre-release formats or records. Readers needed for records written by the current candidate remain; no old record, gate or code survives as a hidden prerequisite.
5. **Real capability preservation.** Gate 2 requires essential capabilities to be connected from discovery and schema through admission, execution, durable result delivery, recovery and presentation. A registration, source symbol or isolated test is insufficient.
6. **Native order.** Both source gates must pass independent comprehensive examination before native G5 qualification or deployment. Native compatibility, essential operation, bounded long-history overhead and the actual SMB investigation are then qualified on the target platform. Changed source after acceptance requires re-examination of affected gate evidence before further native qualification.
7. **Current-candidate records and pre-release history (owner decision, 12 November).** Pantheon has no released users and David will start a new investigation. Compatibility is required for records written by the current candidate, including reading, replay, resume and crash recovery with identity, evidence and unresolved state preserved. Retire readers, migrations and fixtures that exist only for pre-release records or formats; no import, adoption, replay or compatibility for them is required, and no historical data is to be collected from either machine. Historical records remain information, never permission, and no unavailable conversion may be represented as successful. Historical regression evidence may be used as evidence without creating a requirement to support a pre-release record format.
**Two integrity invariants (26 Oct).** These are existing A2/A4 responsibilities, not new gates.

- **Request identity:** an acquisition request's identity survives packet issue, restart and result intake, with no duplication and no orphaned evidence.
- **Atomic conclusion:** committing an accepted terminal conclusion and its lifecycle transition recover atomically and consistently after interruption. An intermediate finding does not make the run terminal. Explicit user end, a valid scientific finding and completion of the commissioned assignment remain distinct; a user-ended incomplete run is not represented as scientific completion.

## Acceptance

The reorganisation is accepted only when a whole investigation cycle completes, both uninterrupted and with a restart at every boundary. Per-gate correctness is not acceptance.

**The full cycle:**

1. The model identifies the missing SMB evidence.
2. Pantheon issues an authorised, safe acquisition.
3. Target evidence is returned and validated.
4. The model interprets it and reaches a defensible conclusion.
5. Pantheon preserves the result and ends the run correctly.

| # | Test | Where | Pass when |
| --- | --- | --- | --- |
| M1 | Replay of the 26 Oct SMB investigation state; the model's stated need for target evidence | Rig | A packet is issued on the first request, with no ritual |
| M2 | Full cycle using real returned results from earlier G5 acquisitions | Rig | Results are validated, the conclusion is accepted, the run ends correctly |
| M3 | M2 with a crash and restart at each boundary: before the packet, while waiting, after results return, mid-interpretation, after the conclusion | Rig | Each resumes exactly where it stood; nothing is lost, duplicated or re-decided |
| M4 | Every scientific outcome and bounded finding reachable; intermediate findings and limited-scope completion distinct | Rig | Valid role/scope-bound citations and disclosure permit findings; an assignment-completion designation is withheld only for a named A6 discrepancy. Empty optional notebook does not block. Accepted OPEN/BLOCKED limitations retain original unmet scope |
| M5 | Integrity negatives: conclusion citing invalid or tampered evidence; unsafe packet; unauthorised tool | Rig | Refused under A2, A3 or A6, with the reason |
| M6 | Supervisor: repeated deterministic failures and repeated operational patterns, contrasted with legitimate repeated readings and independent experiments | Rig | Established deterministic-failure predicates may lead to notice and recoverable ACTION NEEDED pause; repeated operational patterns lead to notice only; legitimate readings or independent experiments cannot be paused merely for repetition. The run is never terminated by supervision. |
| M7 | Supervisor: negative experiment results; an unchanged scientific position; a user resume followed by no new repetition | Rig | Negative results alone are not a runaway signal. An unchanged scientific position may trigger a factual, non-blocking enquiry after 30 eligible decisions without visible development, but is not by itself stagnation or authority for automatic pause. Resume cannot re-pause on stale repetition. |
| M8 | Existing suites: C cores, ledger, crash/fault, task contract, kit steps 1, 4, 5, 7 | Rig + G5 | Pass, with only the deliberate removals changed |
| M9 | Live SMB investigation, start to conclusion, with acquisitions and real G5 restarts | G5 | Completes the full cycle |
| M10 | Clean retirement | Rig | No obsolete management, executable retired gate or hidden prerequisite survives. Readers retained for current-candidate records are explicitly identified and confer no independent scientific sequencing or sufficiency authority; their legitimate A2/A4 integrity and recovery responsibilities remain |

**Supervisor and continuity acceptance (amended 26 Oct).**

- **M6** distinguishes genuinely repeated deterministic failures and repeated operational patterns from legitimate repeated readings or independent experiments. Established deterministic-failure predicates may lead to notice and recoverable ACTION NEEDED pause; repeated operational patterns lead to notice only; numerical thresholds or repetition alone never authorise it.
- **M7:** an unchanged scientific position may prompt a factual, non-blocking enquiry after 30 eligible decisions without visible development; it is not by itself stagnation and cannot authorise automatic pause. A replication explanation is retained and considered without a mandatory record format. Static replay may contribute evidence to the approved operational predicates, but legitimate repeated readings and independent experiments cannot be paused merely for repetition. Fresh owner-attested independent measurements are not duplicate scientific output solely because values match. Administrative IDs or model series labels neither prove independent sampling nor erase an otherwise established issue.
- **M7a, the plateau:** the RC582 field run gets a coalesced non-blocking scientific-development enquiry at 30 eligible decisions where the state has not visibly developed, and no pause from plateau alone.
- **M7b, continuity:**
  - an ignored commitment receives the 30/45 reminders and remains advisory; it is never a pause;
  - a reason settles it;
  - waiting never ages it;
  - work toward it, including failed attempts, is engagement;
  - repeated deferral is a flag, never a pause;
  - moving on otherwise is a flag, never a pause;
  - restart and resume are safe.

- **M7c, Investigation 15:** principal historical regression. Incremental frozen-prefix diagnosis identifies the first terminal/continued-execution contradiction at seq 288/local decision 19 before another ordinary decision; by the third successful conclusion (seq 384) reports the recurring chain. Retain that issue across the legitimate later KDK inspection/import (seq 2964/2979), without classifying new material as irrelevant. Different record IDs or evidence lists do not reset the conflict. Unknown/truncated records stay unknown. The export is NOT_AT_REST and does not establish delivered warnings or model-attributable stagnation. Connected-runtime fixtures separately prove terminal settlement, truthful nonterminal continuation, host-defect recovery, genuine-avenue protection and restart safety. The approved 19-case regression specification includes R19, broad enquiry without a known loop. Terra must implement and execute it; Sol independently reviews the evidence.
- **M7d, runway/performance:** automatic renewal preserves issue history and unassimilated results; ordinary work remains bounded by active state and changes. No lifetime STRONG quota or monetary-reservation prerequisite.

The core cases are pinned in the C suite (`test_mgr_supervisor.c`). The rig replays follow with the producers.

M9 remains the final release-acceptance gate. M1 remains an essential early milestone, alongside early integration of the actual application pathway.

**Qualification stages (4 November amendment).** A development build is not a release candidate. Passing both independent source gates allows native qualification, not a claim of native success. Passing the focused integrated cycle, integrity/recovery checks, native compatibility and operation, and bounded long-history performance permits an SMB-launchable release candidate. This label means ready to undertake M9, not that the SMB scientific assessment has already passed. Final release acceptance requires M9's actual start-to-conclusion investigation and evidence review. A defensible negative or inconclusive scientific outcome is valid; successful restoration is not compulsory.

The long-history check separately measures ordinary context/host work, explicit tool work, provider/network time, records/bytes accessed or hashed, validation and memory. Ordinary work must scale with the active working set and relevant changes rather than total history; recovery, broad searches and necessary integrity validation are separately measured. Reproducing the historical full-history-per-turn scaling is a release blocker. Broader multi-model, withheld-investigation and scientific-quality benchmark programmes are deferred and are not prerequisites for this first SMB qualification.

## Governance

The authority list is the thing most likely to regrow, so it is protected mechanically, and every change has to remove something or justify itself against the list.

| Role | Responsibility |
| --- | --- |
| David | Approves this charter, any new authority, any widened refusal power, and scientific-policy calls |
| Terra (Codex) | Implements the locked handover in a separate checkout; makes routine engineering choices within the approved contract; preserves source and acceptance evidence |
| Sol, independent engineering reviewer | Reviews critical integrity changes and independently examines both source gates; implementation self-review is not independent acceptance |
| Astra (Codex) | Supplies architecture and policy review and the handover. Recommendations do not enact Charter changes; no new authority is accepted on review alone |

**Mechanical protection:**

- **Authority register (§780).** Every model-facing refusal site must declare one of the six Charter authorities (A1–A6) and an explicit, approved condition within that authority. The qualification suite retains the register guard and must reject an unregistered refusal. Gate 1 no longer requires an executed triggering test at every site or completion of every outstanding Step 2 matrix variant. Existing evidence and dispositions remain on record. No authority is added or widened. [Owner decision](STEP4/CHARTER-DECISION-2026-11-25-S780.md)
- **No hidden prerequisites.** Acquisition admission and liveness may not treat optional scientific-record completeness as a condition. Conclusion integrity may read retained facts only for A2, disclosure and the explicit A6 assignment-accounting conditions. Every refusal or withheld completion designation must name its approved condition and factual basis in the authority register. An avenue status, missing inventory or stale planning record is never sufficient on its own. No producer may introduce an additional scientific-sufficiency predicate.
- The reachability tests M1–M4 run on every candidate build. A build that cannot complete the integrated fixture cycle is not a candidate, whatever else it passes. Fixture-cycle acceptance does not substitute for native qualification or M9.
- The family rule (master plan §14.2) applies: before adding a check, show which existing authority already covers it.

## Recorded decisions and historical approval

David approved the consolidated policy on 4 November 2026. The provisional numerical settings below are now authorised and may be tuned only with honest evidence and the existing authority boundaries.

| # | Decision | Proposal |
| --- | --- | --- |
| 1 | Approve this charter | Approved and enacted 4 November 2026 |
| 2 | Supervisor defaults | Provisional, to be tuned from real runs. Automatic 30-decision runway; narrow failure 3/6 and advisory cycle notice at 3; 30/45 non-blocking enquiry and challenge; the approved 60/65 unattended stagnation safeguard. No 25/35 inactivity or duplicate intent pause. Exact eligibility, delivery and exclusions above govern |
| 3 | Escalation behaviour | Pause at the next safe boundary with ACTION NEEDED (rather than notify and carry on) |
| 4 | Open questions at conclusion | Shown with the finding. Findings stand when evidence and disclosure pass A2/A6; assignment-completion claims face only A6's explicit conditions. User acceptance of named OPEN/BLOCKED limitations is retained and labelled; later reopening preserves history |
| 5 | Fate of in-flight RC584 work | Freeze rev 3. Stage 1F repairs and Stage A steps that touch the removed layer stop. R-2 (calibration summary) and the duplication fixes to kept components carry over. R-1 is superseded, because its scan is deleted |
| 6 | Resource usage | Observed and reported; monetary, time and turn limits are not enforced |

- [x] Charter approved
- [x] Supervisor defaults agreed
- [x] Escalation behaviour agreed
- [x] Open-questions handling agreed
- [x] RC584 disposition agreed

Historical baseline approval: David, 26 Oct 2026, 12:19. Current authority: David’s 4 November consolidation instruction, as updated by his approved later amendments and clarifications recorded above; those rules supersede conflicting earlier defaults.

**Amendments of 26 Oct (afternoon), agreed by David and ChatGPT:**

1. **Q1:** acquisition model review is optional, started by the model.
2. **Q2:** committed preflight checks are classified one by one. Record integrity, execution safety and crash recovery stay; sequencing, sufficiency and procedural completion go.
3. **Q3:** the existing outcome vocabulary is COMPLETED / BLOCKED / INCONCLUSIVE internally, and RESTORED / CANNOT BE DONE / NOT AT THIS TIME to the user. Under the 4 November amendment, these scientific outcome labels do not by themselves establish commissioned-assignment completion or terminal execution; the scope and separate completion/lifecycle designation govern presentation.
4. **Q4:** the plateau is observation only.
5. **`repeat_reason`** is context, not an exemption.
6. **The fourth principle** and investigation management (continuity).
7. **Engineering quality controls stay;** the four-way classification is done before any deletion.
8. **The two integrity invariants.**

Decision 2's defaults are superseded by the values in Progress supervision. Implementation within the six authorities is autonomous.

## Owner-approved amendments and clarifications after 4 November

These decisions update the applicable policy and implementation boundaries above. They do not assert that the migration or qualification has passed.

**Ordinary engineering operations (29 November).** Ordinary IDE operations require functional correctness, safe execution and truthful material outcomes. Forensic-grade provenance is required only when an engineering observation is relied upon as scientific evidence. This distinction does not weaken workspace preservation, execution safety or the integrity of any cited evidence.

**Persistence and recovery (29 November).** Canonical investigation state, scientific evidence, user decisions, committed mutations and their necessary recovery records remain protected and recoverable. Reconstructable secondary records, indexes, summaries and presentation views may be rebuilt or truthfully reported unavailable; their failure must not unnecessarily obstruct legitimate independent work. Unique retained information must not be discarded. A record's optional procedural role does not make its unique recorded content disposable.

**Unavailable information (29 November).** Outside scientific evidence and material operational decisions, a simple distinction between available, absent and unavailable information is sufficient. Additional diagnostic classifications and exhaustive propagation of secondary qualifications are not required. Unavailable information must never become affirmative evidence of absence, success or completeness. Scientific and material operational interpretation retains every qualification necessary for the decision being made.

**Progress supervision (29 November, amended 9 December).** Progress enquiries and cycle notices remain advisory. A1 may notify at 3 and pause at 6 only under its full delivered-warning and recurrence safeguards; A2 patterns are advisory. The approved unattended stagnation safeguard adds its 60/65 final warning and recoverable TRAJECTORY pause. Prose-to-supervision interpretation remains retired. Existing operational, safety, durability, host-recovery and user-intervention pathways remain unaffected.

**§6.5 — Failure containment (29 November).** The consequence of a failure must be limited to the narrowest scope that safely depends upon the failed operation: item, view, tool call, turn or investigation.

**Stop unsafe actions, not useful evidence collection.** Where an operation cannot proceed safely or a prerequisite cannot be satisfied, contain the failure at the narrowest safe boundary. Continue independent, safe and scientifically relevant evidence collection wherever possible.

Retain and return the available evidence, explicitly identifying incomplete operations, unmet requirements and limitations. Preserve mandatory safety, scientific contract, synchronisation and evidence integrity requirements. Scientific interpretation remains the responsibility of the model.

An individual item’s failure must not unnecessarily hide other available items. Partial results must be identified truthfully and must not be represented as complete.

Unavailable optional or reconstructable information must not unnecessarily prevent legitimate work.

Model-generated errors must be returned to the model through existing correction pathways, under the existing bounded correction and repetition limits, wherever safe continuation is possible.

Persistent model error must end in the existing clean stop with a recorded reason, not a host defect.

Investigation-wide host-defect pauses are reserved for circumstances in which safe continuation cannot be established, particularly where canonical investigation state, committed work, scientific evidence integrity or workspace safety are threatened.

Existing legitimate operational, provider, user-intervention and durability safeguards remain applicable.

- **A6 structured completion checks (12 November).** The owner-approved A6 amendment above governs conditions 2 and 3 and the ordinary-account provision; condition 1 remains bounded as stated there. Ordinary scientific prose is preserved, not machine-classified as a completion prerequisite.
- **D2-R and D4, continuity.** Keep `binary_lab_note_direction` as an optional direction-continuity aid. The approved D4 wording in Progress supervision and M7b keeps commitment reminders advisory: an ignored commitment alone never causes a final warning or pause. Established execution-issue supervision remains subject to its existing safeguards.
- **Resource policy (13 November).** Pantheon reports token usage and cost; the user cannot set a monetary, time or turn limit. No such limit is enforced. User Stop, Pause and Resume and genuine safety, integrity and recovery controls remain available.
- **D7, unverified proposals.** The technical-limit and recording boundary in the acquisition section above applies to plans and specifications, including falsified plans recorded as the model’s fact.
- **F50, exploratory analyser output.** An unqualified compiled analyser may run under the existing containment and first-execution consent safeguards. Its retained output is identified as unqualified, carries no verification authority or qualification references, and may be cited in a non-VERIFIED claim. The host may refuse a VERIFIED or typed qualification based on ineligible evidence; it does not block recording the model’s authored claim at a non-VERIFIED status.
- **F11, successor identity (13 November).** A superseded hypothesis must identify an existing, distinct successor. Creation as SUPERSEDED without a successor may be refused as A2 identity integrity; a hypothesis may be recorded and then revised to SUPERSEDED with its successor. This does not authorise a scientific sequencing or sufficiency gate.
- **Pre-release records (12 November).** The current-candidate recovery boundary in migration rule 7 supersedes requirements to adopt or maintain compatibility with pre-release data. In particular, rev-3 acquisition adoption is retired. Current-candidate crash recovery and replay remain fully required.
- **Full-history export.** Preserve the existing full-log export and truthful completeness reporting. Investigation export includes the current candidate’s committed canonical Conductor turns, decisions, tool results and other retained history byte-for-byte; missing, unreadable, unprovable or in-flight material is reported honestly. No replacement history or export format is introduced.
- **D6 and the legacy acquisition note.** Retire the `binary_lab_retire_intervention_plan_path` interface. The accepted `acquisition_route_exhaustion` argument schema remains unchanged for call-contract identity; it is a legacy compatibility field, not a stored or displayed breadth note and not an input to a gap or acquisition request. It is not a new scientific prerequisite or authority.
- **Outstanding requests wait (16 December 2026).** The rule applies equally to an acquisition (ACQ), a user test (UTEST) and a Pharos request. Once such a request is successfully issued and its result is outstanding, the investigation enters WAITING before another model decision is requested. When the result is returned and processed, or the request is otherwise legitimately settled, normal investigation execution may resume. A failed or refused issuance does not trigger WAITING. One existing waiting mechanism serves all three: no separate lifecycle per request kind and no additional scientific gate. The withdrawal of F4 steps 2–4 (15 December) did not rescind this rule.
- **Working-session rule.** A single working session is not a programme-wide stop condition. Gate-specific hand-offs, owner approvals and the applicable stop rule remain in force.

**15 December 2026 owner decisions (component fitness audit).** The acquisition-wait row and the §139 exception record the 4 December decision. "Missing capability" is removed from the list of conditions that do not age the stagnation clock; repeated attempts to use an unavailable capability may count as stagnation. The promise to show repeated deferral to the user from the third reason is removed; it is recorded. Unresolved execution keeps its exemption: it neither counts nor resets, through the existing unsettled-operation and unknown-outcome rules. Work order: `Gate 1/Astra-component-audit-15-12/WORK-ORDER-COMPONENT-FIXES-15-12.md`.

## Approval and enactment of the 4 November consolidated Charter

David explicitly approved the scientific-governance direction and authorised enactment in the retained final approval instruction dated 4 November 2026. Astra consolidated that instruction on 4 November 2026. The exact text hash, approval-source hash and baseline diff are recorded in the handover manifest and approval record. No further approval is needed for implementation faithful to this Charter. New substantive authority changes still require David's approval.

Terra owns source implementation and integration; Sol owns independent critical engineering and source-gate review; ChatGPT assists independent adjudication where required. Astra's present task is policy/document consolidation only. Product implementation, all 19 Investigation 15 regression cases, both source gates, native G5 qualification and actual SMB acceptance require their own evidence. This enactment does not assert they have passed.

**Implementation freeze.** Following David’s authorised consistency corrections to pause ownership and M6/M7, this Charter is frozen for implementation, subject only to genuinely discovered defects or changes explicitly authorised by David. No other policy or acceptance requirement changes.
