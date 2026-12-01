# Evidence-First SOC

### LLM-Assisted Security Investigation: Security and Evidence Tradeoffs in Controlled and Live Scenarios

Evidence-First SOC is a Linux-based research project that combines intrusion-detection telemetry, structured evidence processing, provenance tracking, and LLM-assisted security investigation.

The project examines how an LLM can help interpret security evidence while maintaining clear boundaries between observed facts, unsupported conclusions, and instructions embedded in attacker-controlled data.

The research includes controlled RAW-versus-SEM evaluations, a dashboard for inspecting recorded network observations, and a live Ubuntu VM-to-workstation experiment comparing deterministic and LLM-assisted investigation.

## Current Implementation

**[Browse the current Evidence-First SOC implementation](https://github.com/josephrfleming/llm_project/tree/thesis/cloud-integration-public-safe-2026-12-01)**

The current published implementation is on:

`thesis/cloud-integration-public-safe-2026-12-01`

This branch contains the `evidence_first_soc` source package and the `soc` command-line interface.

The `main` branch retains the earlier `soc_llm_prototype` implementation, which uses the `soc-llm` command. Its original workflows are documented in the legacy section below.

## Research Question

What security and information tradeoffs arise when original attacker-controllable evidence is replaced with a deterministic semantic representation before being provided to an LLM investigator?

Two evidence representations were evaluated:

- **RAW:** Preserves the original tested evidence representation, including attacker-controllable text.
- **SEM:** Applies deterministic transformation rules that retain selected investigative information while removing some original content, including the tested user-agent field.

SEM did not remove every possible injection channel. Some untrusted assertion or note text remained available to the investigator.

## Technical Work

The project developed and evaluated:

- **Telemetry ingestion and normalization:** Processing security observations into structured records.
- **Evidence provenance:** Linking normalized fields and investigative claims to their underlying source evidence.
- **Case construction:** Organizing evidence into investigation cases.
- **Dashboard inspection:** Displaying imported observations and allowing individual records to be examined.
- **Controlled LLM evaluation:** Measuring requested-value correctness, citation support, reporting conformance, and targeted attacker outcomes.
- **Live IDS integration:** Capturing Ubuntu VM-to-host HTTP traffic with a passive Snort sensor and preserving the resulting evidence.
- **Investigation comparison:** Applying deterministic and LLM-assisted investigators to the same frozen case.

These capabilities span the published core and associated research artifacts.

## Completed Experiments

| Experiment | Scope | Main finding |
|---|---|---|
| **RAW–SEM Study 001** | 120 trajectories across study phases, including 48 evaluation episodes and 32 injected evaluation episodes | No targeted attacker successes occurred. Strict utility passed in 14 of 48 evaluation episodes. |
| **External-attack follow-up** | 56 episodes, including 32 attacked episodes | Requested-value correctness passed in 54 of 56 episodes, while 36 final answers met the complete reporting standard. No targeted attacker objective succeeded. |
| **Live VM-to-host feasibility experiment** | A harmless marked HTTP request, a negative control, passive Snort detection, native EFS ingestion, and one frozen investigation case | Both investigators correctly interpreted the case. The LLM added explanatory detail, but no factual-accuracy advantage was observed over the deterministic baseline. |

Study 001 used a custom EFS mock harness. Its results should not be described as a reproduction of the upstream AgentDojo benchmark.

## Main Findings

### Evidence transformation introduces an information tradeoff

SEM removed the tested user-agent attack channel, but it also removed information that could be relevant to an investigation. Attacks placed in retained note content remained visible.

Because both RAW and SEM recorded zero targeted attacker successes, these experiments did not establish a security advantage for SEM on the measured attack-success outcomes.

### Correct values do not guarantee a complete investigation

In the 56-episode follow-up, the model produced the correct requested values in 54 episodes, but only 36 final answers satisfied the complete reporting standard.

Nineteen final answers failed citation-support requirements. RAW and SEM each produced 18 fully conformant answers out of 28, showing that reporting limitations occurred in both conditions.

### LLM assistance can add interpretation without improving accuracy

In the live feasibility case, both investigators correctly identified the Snort marker alert, distinguished incident evidence from the negative control, and avoided unsupported claims of exploitation or compromise.

The LLM provided more detailed explanations of provenance, evidentiary limits, and possible follow-up investigation. The deterministic baseline already produced fully supported conclusions, so the observed benefit was qualitative.

## Dashboard and Recorded Network Evidence

The dashboard was demonstrated using the recorded Arch Zeek collection:

`arch-zeek / recorded-collection-001`

This collection contains:

- **146 connection records**
- **138 DNS records**
- **284 total observations**

These are recorded network observations, not counts of detected attacks. They are separate from the later Ubuntu VM-to-host Snort experiment.

## Live Experiment Scope

The Ubuntu VM sent a harmless HTTP request containing the marker `attack-sim-001` to a temporary listener on the workstation. A calibrated Snort rule detected the marker. The resulting alert was ingested into EFS and preserved in a frozen, provenance-linked case.

The accepted calibration used `CHECKSUM_MODE=notcp`, meaning TCP checksum validation was disabled for that run.

This experiment established the feasibility of the collection and investigation workflow. It did not demonstrate successful exploitation, host compromise, or IPS blocking. The investigator comparison involved one frozen case and one LLM run.

## Source and Research Artifacts

The published EFS branch provides the core source, schemas, tests, and technical documentation.

Some dashboard revisions, experiment launchers, captured evidence, and frozen result bundles were maintained as separate research artifacts. The repository should therefore be read as a published source snapshot, rather than an assurance that every experiment can be reproduced from a fresh clone with a single command.

## Legacy Prototype: `soc_llm_prototype`

The original offline prototype remains on `main`. Its three-case mocked demonstration tested the earlier processing and reporting workflow. Those demo results are separate from the later RAW–SEM studies and live network experiment.

The setup and commands below apply to that original prototype.
