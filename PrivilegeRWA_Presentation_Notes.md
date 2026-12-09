# PrivilegeRWA: Complete Presentation Playbook & Verbatim Speaker Script (17 Slides)

This companion document accompanies [PrivilegeRWA_Presentation.pptx](PrivilegeRWA_Presentation.pptx), the 10-page IEEE conference report [PrivilegeRWA_Report.pdf](report/PrivilegeRWA_Report.pdf), and the CS-student guide [EXPLANATION_FOR_CS_STUDENTS.md](EXPLANATION_FOR_CS_STUDENTS.md).

Every slide below includes:
1. **Suggested Timing & Delivery Cue** (paced for a crisp **15-minute presentation** + Q&A),
2. **Verbatim Speaker Script** (written to sound natural, confident, and clear when spoken aloud, with smooth transitions between slides), and
3. **Detailed Technical Backup Notes** (exact equations, Z3 encodings, file paths, gas totals, and benchmark tables in case faculty interrupt with a deep-dive question).

---

## Master Pacing Guide (~15 Minutes Total)

| Slide | Topic | Target Time | Cumulative | Key Visual / Point-To Cue |
| :---: | :--- | :---: | :---: | :--- |
| **1** | Hero Title & 4 KPI Cards | 0:45 | 0:45 | 4 KPI cards along bottom |
| **2** | Motivation: RWA Paradox | 0:55 | 1:40 | DeFi vs. ERC-3643 contrast |
| **3** | ERC-3643 Architecture & Roles | 0:45 | 2:25 | Separation-of-Duties rule (`owner` vs. `agent`) |
| **4** | 6-Module Neuro-Symbolic Pipeline | 0:55 | 3:20 | Left-to-right pipeline flow |
| **5** | Modules 1 & 2 (CFG Dominance + LEMUR/SpecGen/Z3) | 1:15 | 4:35 | 5 Z3 Axioms & Phase 1 / Phase 2 repair |
| **6** | Modules 3 & 4a (BFS + 3-Tier Formal Validation) | 1:05 | 5:40 | Z3 Array BMC, Foundry/Halmos, PyEVM tiers |
| **7** | Module 4b (4-Gate CEGIS Automated Patching) | 1:00 | 6:40 | 4 gates + unified diff preview |
| **8** | Ground-Truth Recovery (26/26 & 45/45) | 0:50 | 7:30 | Horizontal chart (`0` vs. `11` FPs) |
| **9** | Benchmark Suites (15 Part A + 5 Official Part B) | 0:45 | 8:15 | 3 bug classes + benign controls + `O01`–`O05` |
| **10** | Verified Multi-Tx Exploits (`V02`, `V12`, `V07`) | 0:55 | 9:10 | `k*=2`, `k*=3` chains + Halmos witness address |
| **11** | Head-to-Head vs. 4 Established Baselines | 1:05 | 10:15 | 5-system grouped bar chart |
| **12** | Empirical LLM Soundness (Stress Test + Live Gemini) | 1:00 | 11:15 | Live Gemini `TREXToken.pause` repair chart |
| **13** | Part B Overview: Official ERC-3643 v4.1.3 Audit | 0:50 | 12:05 | `5/5` official variants vs. baselines |
| **14** | **Upstream Bug 1:** `Token.recoveryAddress` | 1:05 | 13:10 | Root cause + live PoC + 4-gate diff |
| **15** | **Upstream Bug 2:** Bare Implementation `init()` | 0:55 | 14:05 | 6 affected contracts + honest threat model |
| **16** | Interactive Web Dashboard & Live Demo | 0:45 | 14:50 | 4-step auditor workflow / live browser switch |
| **17** | Final Clearance Scorecard & Conclusion | 0:40 | 15:30 | 9-row green scorecard $\to$ Open for Q&A |

---

## Slide 1: Hero Title Slide — PrivilegeRWA Overview
* **Target Time:** `0:45` | **Visual Cue:** Gesture briefly to the 4 headline KPI cards at the bottom as you state the headline results.

> **Speaker Script:**
> "Good afternoon everyone. I am Ankit Yadav, and today I am presenting **PrivilegeRWA** — a sound and complete neuro-symbolic verification, formal exploit validation, and CEGIS automated patching framework for regulated Real-World Asset smart contracts, specifically the **ERC-3643 (T-REX)** standard.
>
> Before diving into the architecture, here are the four headline takeaways of our work: First, we achieve **100% ground-truth role recovery** across both our 6-contract reference suite (`26/26`) and the full 9-contract unmodified Official ERC-3643 v4.1.3 standard (`45/45`) with **zero false positives**. Second, across 20 benchmark suites, PrivilegeRWA achieves **100% True Positive Rate and 0% False Positive Rate**, outperforming four real external baselines — Stock Slither CLI, Semgrep, syntactic Slither-Modifier checking, and live zero-shot Google Gemini. Third, every vulnerability is backed by **real concrete and symbolic exploit proofs** in Foundry, Halmos Z3, and live `py-evm`. And fourth, we automatically synthesize and 4-gate verify **18 out of 18 minimal security patches** — including a patch for a real upstream ONCHAINID-binding flaw we discovered in unmodified Official ERC-3643 v4.1.3. Let's start with why regulated RWA tokens break existing analyzers."

### Technical Backup Notes
* **Author:** Ankit Yadav (`2018CS50401`), CSE, IIT Delhi — COL862 Project 2.
* **4 KPI Cards:**
  * `26/26 & 45/45` Role Recovery (`100%`): Part A (6 contracts) + Official ERC-3643 v4.1.3 (9 contracts).
  * `100% / 0%` TPR / FPR across 20 suites (`15` Part A + `5` Official) vs. 4 real external baselines.
  * `12 / 12` Real Foundry (`forge 1.10.1`), Halmos (`0.3.3 --solver z3`), and live `py-evm` exploit proofs.
  * `18 / 18` 4-Gate CEGIS patches (`12` Part A + `5` Official variants + `1` unmodified official `Token.recoveryAddress` fix).

---

## Slide 2: Why Regulated RWA Tokens Break Existing Analyzers
* **Target Time:** `0:55` | **Visual Cue:** Left card = regulatory mandate; Right card = the four concrete failure modes of existing tools.

> **Speaker Script:**
> "In standard DeFi ERC-20 tokens, the core security assumption is simple: nobody should be in charge. If an admin can freeze wallets or move user tokens without consent, security tools immediately flag it as a backdoor.
>
> Regulated Real-World Asset tokens — like tokenized company shares, government bonds, or real estate built on **ERC-3643** — flip that assumption completely. Under SEC, MiCA, and banking regulations, these contracts *must* include privileged entry points: `forcedTransfer` for court-ordered asset seizures, `recoveryAddress` to migrate tokens if an investor loses their private key, `setAddressFrozen` for sanctions enforcement, and governance hooks like `setIdentityRegistry` and `setCompliance`.
>
> Because those powerful functions are intentionally present, existing tools fall apart in four ways: Off-the-shelf static analyzers like Stock Slither CLI and Semgrep have no concept of RWA governance roles — they emit 81 to 326 style and lint alerts per suite with **0% access-control detection**. Syntactic modifier checkers raise **100% false positives** on safe inline `require()` guards and **11 false positives** on official ERC-3643 batch wrappers, while missing subtle role confusion and missing domain invariants. And standalone LLMs suffer from confirmation bias, stochastic non-determinism, and produce zero formal proofs. To understand what we must verify instead, let's look at the ERC-3643 role hierarchy."

### Technical Backup Notes
* **Stock Slither CLI (`v0.11.6`):** `81` identical alerts across clean, buggy, and control Part A suites (`61` `naming-convention`, `10` `reentrancy-events`, etc.) and `294` alerts on Part B (`0` strict access-control alerts).
* **Semgrep CLI (`v1.187.0 --config p/smart-contracts`):** `84–87` alerts on Part A (`42` `use-custom-error-not-require`, `30` `use-short-revert-string`, `5` `use-ownable2step`) and `326` alerts on Part B (`0%` AC detection).
* **Standalone Live Gemini (`gemini-3.5-flash-lite` / `3.6-flash`):** Missed `V10`, flagged `C01`, missed `O02`, missed upstream `Token.recoveryAddress`; `gemini-3.6-flash` stochastically returned `[]` on `V05` in one trial.

---

## Slide 3: ERC-3643 Architecture & Separation-of-Duties Hierarchy
* **Target Time:** `0:45` | **Visual Cue:** Sweep across the 4 role columns left-to-right from `Owner` down to `Public`.

> **Speaker Script:**
> "Think of an ERC-3643 suite like a regulated bank backend composed of 6 interacting contracts in our reference suite, and 9 multi-file upgradeable contracts in the official v4.1.3 standard. Everything hinges on a strict **Separation-of-Duties hierarchy** across four role tiers:
>
> At the top, the **Owner** is root governance — exclusively responsible for appointing agents via `addAgent`, rewiring the `IdentityRegistry` or `ModularCompliance` contracts, and upgrading proxies via `useTREXVersion`.
>
> Second, the **Agent** is the day-to-day operational clerk — allowed to execute `forcedTransfer`, `mint`, `burn`, `setAddressFrozen`, and `recoveryAddress`, *strictly bounded* by KYC and ONCHAINID checks. Crucially, an Agent must **never** be allowed to swap out the KYC or compliance registries, or promote new agents.
>
> Third, **System Service Roles** — like `bound_identity_registry`, `bound_token`, and `deployer` — restrict cross-contract storage writes and compliance hooks to authorized sibling contracts.
>
> Finally, **Public** users are everyday investors — and Adversary Profile 1 in our threat model — who may only call standard `transfer()` subject to KYC and compliance limits. Now let's see how PrivilegeRWA verifies this entire hierarchy end-to-end."

### Technical Backup Notes
* **Part A (6 concrete contracts):** `TREXToken`, `IdentityRegistry`, `IdentityRegistryStorage`, `TrustedIssuersRegistry`, `ClaimTopicsRegistry`, `ModularCompliance` (inheriting `Ownable` and `AgentRole`).
* **Part B (9 official upgradeable contracts):** Adds `TREXImplementationAuthority`, `TREXFactory`, and `TREXGateway`, plus OpenZeppelin `v4.8.3` and `@onchain-id/solidity`.
* **Two Threat-Model Adversary Profiles:** (1) Unprivileged `public` attacker trying single- or multi-Tx privilege escalation; (2) Compromised/rogue operational `agent` attempting Separation-of-Duties escalation or cross-ONCHAINID recovery abuse.

---

## Slide 4: PrivilegeRWA — 6-Module Neuro-Symbolic Architecture
* **Target Time:** `0:55` | **Visual Cue:** Trace the 6 cards left-to-right (`1. Extractor` $\to$ `5. Dashboard`).

> **Speaker Script:**
> "PrivilegeRWA is structured as a clean six-module pipeline directly implementing the formal methods from COL862:
>
> **Module 1, the Extractor**, uses Slither to extract CFG-dominating inline guards, transitive internal-call guards, the cross-contract Privilege Graph, a Tarjan-SCC bottom-up call graph, and an **Implementation-Blind view** of every function.
>
> **Module 2, the Neuro-Symbolic Reasoner**, queries an LLM bottom-up in AutoSpec order and gates every single LLM proposal through a **LEMUR + SpecGen + Z3** verifier so zero hallucinations can leak downstream.
>
> **Module 3, the BFS Detector**, diffs the actual on-chain roles against the Z3-certified specifications and runs Breadth-First Search across the Privilege Graph to uncover both single-step and multi-transaction escalation chains (`Tx1 → Tx2 → Tx3`).
>
> **Module 4a, the Formal Validator**, proves reachability across three tiers: Z3 Theory-of-Arrays Bounded Model Checking, real Foundry and Halmos Z3 symbolic harnesses, and live `py-evm` bytecode execution.
>
> **Module 4b, the CEGIS Auto-Patcher**, localizes the exact root-cause declaration, synthesizes minimal patches, and certifies them through a 4-Gate Soundness Oracle.
>
> Finally, **Module 5** wraps the entire workflow in a FastAPI + Mermaid.js interactive dashboard. Let's look more closely at Modules 1 and 2."

### Technical Backup Notes
* **Files:** `extractor.py`, `neurosymbolic.py`, `reasoner.py`, `detector.py`, `validator.py`, `official_validator.py`, `patcher.py`, `dashboard.py`.
* **Artifacts Emitted Per Suite:** Interactive Mermaid graph (`.mmd` / `.dot`), structured JSON audit (`_analysis.json`), Markdown security report (`_report.md`), Foundry/Halmos Solidity harness (`Exploit_*.t.sol`), and CEGIS unified patch (`Patch_*.diff`).

---

## Slide 5: Modules 1 & 2 — Dominance-Aware Extraction & LEMUR/SpecGen/Z3
* **Target Time:** `1:15` | **Visual Cue:** Left card = static soundness; Right card = how we make the LLM sound and complete.

> **Speaker Script:**
> "This slide covers our two biggest technical defenses against false positives and LLM hallucinations.
>
> On the left, **Module 1** goes far beyond naive modifier regexes. First, we check **Control-Flow Graph dominance**: an inline `require(msg.sender == owner())` or Solidity 0.8 `if (...) revert OnlyAdminCall();` is only credited if it strictly dominates *every* state-writing node — a check placed after a balance write or inside only one `if`-branch is automatically rejected. Second, we resolve **transitive internal calls** over `SlithIR`: in official ERC-3643, functions like `batchForcedTransfer` have no modifier on their header because they call `forcedTransfer` internally. Following those calls eliminates all 11 false positives that naive Slither rules suffer. Third, we build an **Implementation-Blind projection**: before prompting the LLM, we strip out *all* actual modifiers and inline checks so the LLM only sees the signature, NatSpec, state writes, and policy — completely defeating the FM-Agent Implementation-Bias Trap.
>
> On the right, **Module 2** treats every LLM output as an untrusted candidate hypothesis checked by Z3 against **five formal axioms**: `Ax1` checks Pydantic schema and legal vocabulary; `Ax2` proves in Z3 that the candidate never authorizes a role forbidden by policy; `Ax3` proves Separation-of-Duties on governance state writes; `Ax4` enforces mandatory KYC and ONCHAINID checks; and `Ax5` checks NatSpec and AutoSpec bottom-up callee consistency. If Z3 rejects a candidate, **SpecGen Phase 1** distills *only* the single highest-priority counterexample into a `<Guidance>` prompt; if retries plateau, **SpecGen Phase 2** applies six ranked formal mutation operators until Z3 certifies the spec — guaranteeing **0.0% hallucination leakage**. Next, let's see how Modules 3 and 4a find and prove exploits."

### Technical Backup Notes
* **CFG Dominance:** $d \text{ dom } w \iff \forall \pi = (n_{\text{entry}}, \dots, w),\ d \in \pi$. Rejects guards where `last_guard_idx > first_write_idx`.
* **Z3 Axioms in `FormalSpecVerifier` (`neurosymbolic.py`):**
  * Boolean role predicates: $\vec{r} = (\text{is\_owner}, \text{is\_agent}, \text{is\_bound\_reg}, \text{is\_bound\_token}, \text{is\_deployer})$.
  * `Ax2` Policy Entailment: $\text{UNSAT}(G_{\text{cand}}(\vec{r}) \land \neg G_{\text{policy}}(\vec{r}))$.
  * `Ax3` SoD: $\text{UNSAT}(G_{\text{cand}}(\vec{r}) \land \neg \text{is\_owner} \land (\text{is\_agent} \lor \neg \text{is\_bound\_reg}))$ on `_owner`, `_agents`, `identityRegistry`, `compliance`, `_boundIdentityRegistries`.
* **SpecGen Phase 2 Mutation Operators & Exact Weights:**
  * `M_ROLE_NARROW` (`0.95`), `M_ROLE_SUB` (`0.90`), `M_CHECK_CONJ` (`0.88`), `M_SENS_FLIP` (`0.85`), `M_UNION_SYNC` (`0.80`), `M_SANITIZE_VOCAB` (`0.78`).
  * Scoring equation: $\text{Score}(e) = \sum_{m \in M} \text{times}(m, e, e_t) \cdot \text{weight}(m)$.

---

## Slide 6: Modules 3 & 4a — Multi-Tx BFS & Three-Tier Formal Validation
* **Target Time:** `1:05` | **Visual Cue:** Point to Module 3 on the left, then step down Tiers 1, 2, and 3 on the right.

> **Speaker Script:**
> "Once we have actual roles from Module 1 and Z3-certified expected specs from Module 2, **Module 3** computes the role and invariant differential and runs bounded Breadth-First Search across the Privilege Graph. This automatically stitches together multi-transaction escalation paths — for instance, seizing an `agent` role in `Tx1` to call a properly guarded `forcedTransfer` in `Tx2`.
>
> To prove every finding beyond any doubt, **Module 4a** validates across **three complementary tiers**:
>
> **Tier 1 is Z3 Theory-of-Arrays Bounded Model Checking** for $k \le 3$ transactions. We encode the real Solidity storage mappings — `_agents`, `_balances`, `_identities`, `_boundIdentityRegistries`, `_frozen`, and `_trustedIssuers` — using McCarthy's SMT `Select` and `Store` array axioms. When vulnerable, Z3 returns `SAT` with the exact minimal attack bound $k^* \in \{1, 2, 3\}$. When safe — as on our benign controls or repaired contracts — Z3 returns `UNSAT` along with a **19-guard Unsat Core** mathematically certifying which exact guards block every 1-, 2-, and 3-transaction attack.
>
> **Tier 2** eliminates any abstraction gap by generating real Solidity harnesses executed in **Foundry (`forge 1.10.1`)** — confirming `12/12` concrete exploits in 446 ms — and **Halmos (`0.3.3 --solver z3`)** — symbolically executing actual EVM bytecode over an unconstrained `address symbolicCaller` across all $2^{160}$ addresses, confirming `12/12` symbolic counterexamples in 906 ms.
>
> **Tier 3** deploys the full multi-contract suite onto an in-memory **`py-evm`** blockchain and records real transaction hashes, gas used, and pre/post token balances. Once a bug is proven, how do we automatically fix it?"

### Technical Backup Notes
* **BMC Unrolling Equation:** $B_k = I(s_0) \land \bigwedge_{t=0}^{k-1} T(s_t, \text{act}_t, \text{caller}_t, s_{t+1}) \land \neg \phi_{\text{safe}}(s_k)$ across 12 transition rules and 8 negated safety disjuncts (`validator.py`).
* **19-Guard Z3 Unsat Core (`C01`–`C03` & patched suites):** 12 tracked function/invariant guards + 5 initial-state facts (`init_agents`, `init_bound_reg`, `init_comp`, `init_id_reg`, `init_identities`) + `adversary_model_t0` + `valid_action_t0`. Dropping *any* of the 12 guards flips `UNSAT` $\to$ `SAT`.
* **Halmos `foundry.toml` nuance:** Setting `dynamic_test_linking = false` resolves Foundry 1.10.1's `deployCode` cheatcode incompatibility with Halmos 0.3.3 cleanly.

---

## Slide 7: Module 4b — 4-Gate CEGIS & AlphaRepair Automated Patching
* **Target Time:** `1:00` | **Visual Cue:** Left card = 4-Gate CEGIS Oracle; Right bottom card = exact 4-line upstream `Token.sol` diff.

> **Speaker Script:**
> "Finding a bug is an existential query — find one attack input. Automatically **repairing** it is a harder second-order $\Sigma_2^p$ problem: find a minimal patch $y$ such that for *all* inputs $x$, every exploit is blocked AND every legitimate user workflow still works.
>
> Our **CEGIS Patcher** solves this in four steps. First, AutoCodeRover-style AST localization deduplicates inherited vulnerabilities — so if both `TREXToken.addAgent` and `IdentityRegistry.addAgent` are vulnerable, we pinpoint their single parent declaration `AgentRole.addAgent` and patch it once. Second, we generate candidate fixes via AlphaRepair bidirectional `<INFILL>` and ACFIX ERC-3643 grammar templates, ranked lowest-cost-first by line count, token delta, and entropy.
>
> Third — and most importantly — every candidate must pass our **4-Gate Soundness Oracle**: Gate 1 checks `solc` compilation; Gate 2 re-runs Slither and Z3 Theory-of-Arrays BMC requiring `UNSAT` with a 19-guard Unsat Core; Gate 3 replays the exact `py-evm` exploit and requires it to **REVERT**; and **Gate 4** runs a **5-test `py-evm` Functional Regression Suite** verifying legitimate owner, agent, and investor workflows still succeed — immediately rejecting trivial 'always revert' patches!
>
> The result: **18 out of 18 (100%)** minimal patches certified on Round 1 — 12 Part A variants, 5 official production variants, and the exact 4-line fix shown at the bottom right for the unmodified official ERC-3643 `Token.recoveryAddress` flaw. Let's now examine our empirical results, starting with ground-truth recovery."

### Technical Backup Notes
* **Minimality Cost Function (`patcher.py`):** $C(y) = 1.0 \cdot \text{LinesChanged} + 0.25 \cdot \text{TokenDelta} + 0.5 \cdot \text{MeanEntropy}$.
  * `V05` (`onlyAgent` $\to$ `onlyOwner` swap): `2.04`.
  * `V01`–`V04`, `V06`–`V09`, `V11`–`V12` (modifier insertion): `2.29`.
  * `V10` (4-line `require(identityRegistry.identity(_lostWallet) == _investorOnchainID)`): `7.30`.
* **5 Regression Tests (Gate 4):** (1) Owner configuration call, (2) Agent `registerIdentity`, (3) Agent `forcedTransfer`, (4) Agent valid same-ONCHAINID `recoveryAddress`, (5) Verified investor `transfer`.

---

## Slide 8: Ground-Truth Recovery — Part A (26/26) & Official v4.1.3 (45/45)
* **Target Time:** `0:50` | **Visual Cue:** Point to the red `11 False Positives` bar vs. green `0 False Positives` bar on the left chart.

> **Speaker Script:**
> "Our first empirical benchmark evaluates whether PrivilegeRWA accurately recovers every security-sensitive role, state mutation, and regulatory check without false alarms.
>
> On **Part A**, our 6-contract `TREXSuite.sol`, we recover **26 out of 26 (100%)** ground-truth functions across 82 graph nodes and 3 AutoSpec layers.
>
> Even more importantly, on **Part B** — the unmodified **9-contract Official ERC-3643 v4.1.3** production suite spanning 109 functions and 238 graph nodes — PrivilegeRWA achieves **45 out of 45 (100%)** ground-truth recovery with **zero false positives**.
>
> Look at the red bar on the chart: a standard Slither-Modifier baseline raises **11 false positives** on completely safe official functions. Why? Six `Token.batch*` functions enforce `onlyAgent` transitively via internal calls inside a loop; three governance wrappers like `bindIdentityRegistry` call `onlyOwner` helpers internally; and two functions — `ModularCompliance.bindToken` and `TREXGateway.addDeployer` — use inline guards including Solidity 0.8 custom-error `revert OnlyAdminCall()`. Because our extractor resolves CFG dominance and transitive internal calls, we get **0 false positives**. Now let's look at the 20 benchmark variants we constructed."

### Technical Backup Notes
* **Part A Stats:** 6 contracts, 45 state-mutating functions, 26 ground-truth functions, 82 graph nodes, 109 edges, 3 AutoSpec ICFG layers.
* **Part B Stats:** 9 contracts, 109 extracted functions, 45 ground-truth functions, 238 graph nodes, 366 edges, 3 ICFG layers (`official_erc3643_evaluation.json`).
* **11 Slither-Mod FPs on Official v4.1.3:** `Token.batchTransfer`, `batchForcedTransfer`, `batchMint`, `batchBurn`, `batchSetAddressFrozen`, `batchFreezePartialTokens` (6); `IdentityRegistryStorage.bindIdentityRegistry`, `unbindIdentityRegistry`, `TREXImplementationAuthority.addAndUseTREXVersion` (3); `ModularCompliance.bindToken`, `TREXGateway.addDeployer` (2).

---

## Slide 9: Reproducible Benchmark Suites (15 Part A + 5 Official Part B)
* **Target Time:** `0:45` | **Visual Cue:** Scan the 4 vertical cards (`V01`–`C03`) and the bottom Part B banner (`O01`–`O05`).

> **Speaker Script:**
> "To test detection, formal validation, and patching systematically, we built two reproducible benchmark suites totaling **20 variants**.
>
> On top, **Part A** contains **12 seeded vulnerabilities** spanning all three required RWA security classes — Unauthorized Agent Access (`V01` through `V04`), Unsafe Registry & Configuration Changes (`V05` through `V08`), and Wallet-Recovery Authorization Errors (`V09` through `V12`) — including tricky cases like `V05` role confusion, `V07`'s 3-transaction storage hijack, and `V10`'s missing ONCHAINID binding. Crucially, we also included **3 safe benign controls** (`C01` through `C03`) that replace modifiers with valid inline `require()` guards and an allowed `agent || owner` emergency pause, to strictly stress-test our False Positive Rate.
>
> Along the bottom, **Part B** adds **5 multi-file production variants** (`O01` through `O05`) mutated directly inside the official ERC-3643 v4.1.3 repository — including `O02`'s custom `onlyOwnerOrAgent` role confusion on `Token.setIdentityRegistry`, `O04`'s proxy upgrade takeover on `TREXImplementationAuthority.useTREXVersion`, and `O05`'s removal of a custom-error inline guard in `TREXGateway.addDeployer`. Let's walk through concrete multi-transaction exploits proven on these suites."

### Technical Backup Notes
* **Deterministic Generators:** `scripts/generate_variants.py` (Part A `V01`–`V12`, `C01`–`C03`) and `scripts/generate_official_variants.py` (Part B `O01`–`O05`).
* **Attack Depths Discovered by Z3 BMC on Part A:** $k^*=1$ (`V01`, `V03`, `V04`, `V08`, `V09`, `V10`, `V11`); $k^*=2$ (`V02`, `V05`, `V06`, `V12`); $k^*=3$ (`V07`); `UNSAT` (`C01`, `C02`, `C03`).

---

## Slide 10: Verified Multi-Transaction Exploits (PyEVM + Foundry + Halmos)
* **Target Time:** `0:55` | **Visual Cue:** Left card = `V02` 2-Tx chain & concrete Halmos witness; Right card = `V12` & `V07` cross-contract chains.

> **Speaker Script:**
> "Here are three concrete examples illustrating why single-function static checks are not enough.
>
> On the left, in **`V02_UnprotectedAddAgent`**, `TREXToken.forcedTransfer` *still has* its `onlyAgent` modifier intact! The flaw is in parent contract `AgentRole.addAgent`. Z3 BMC discovers the exact 2-step attack ($k^*=2$): in `Tx1`, a public attacker calls `addAgent(attacker)` (`45,641 gas`); in `Tx2`, now holding the `agent` role, they call `forcedTransfer` (`75,868 gas`) and drain all 1,000 victim tokens. Foundry confirms both exploit tests in 446.8 ms, and Halmos symbolically solves over all $2^{160}$ addresses to synthesize the concrete attacker witness `0x1b03...504e` in 1.05 seconds.
>
> On the right, **`V12`** and **`V07`** demonstrate cross-contract recovery hijacks where `TREXToken.recoveryAddress` itself is completely untouched. In `V12`, an attacker overwrites the victim's ONCHAINID inside `IdentityRegistryStorage` in `Tx1`, allowing `recoveryAddress` to drain 1,000 tokens in `Tx2`. And in **`V07`** ($k^*=3$), Z3 synthesizes a full **3-transaction chain**: `bindIdentityRegistry` $\to$ `modifyStoredIdentity` $\to$ `recoveryAddress`, consuming 223.5k gas on `py-evm`. Across all 12 Part A vulnerabilities, we achieve **12/12 Foundry PASS (avg 445.6 ms)** and **12/12 Halmos Z3 symbolic counterexamples (avg 906.0 ms)**. Now let's compare PrivilegeRWA head-to-head against four real external baselines."

### Technical Backup Notes
* **Full Halmos Symbolic Witness on `V02`:** `symbolicCaller = 0x1b0322f048da4bfb862ac19152d0faf1e79b504e` (`foundry_halmos_benchmark.json`).
* **`V02` PyEVM Totals:** `45,641 + 75,868 = 121,509 gas`.
* **`V12` PyEVM Totals:** `29,712 + 146,211 = 175,923 gas`.
* **`V07` PyEVM Totals:** `223,493 total gas` across 3 transactions (`k* = 3`).
* **Benign Controls (`C01`–`C03`):** `3/3` Foundry defense revert tests PASS; `19-guard` Z3 Unsat Core on all three.

---

## Slide 11: Head-to-Head Benchmarking vs. 4 Established Baselines (Part A)
* **Target Time:** `1:05` | **Visual Cue:** Walk left-to-right across the 3 metric clusters on the grouped bar chart (`TPR ↑`, `FPR ↓`, `Formal Proof Rate ↑`).

> **Speaker Script:**
> "This chart is one of the centerpiece results of our evaluation. We ran four real, established external baselines on the exact same 15-variant Part A benchmark — no toy proxies.
>
> Look at the first cluster, **Access-Control TPR**: **Stock Slither CLI (`v0.11.6`)** and **Semgrep CLI (`p/smart-contracts`)** both score **0% strict access-control detection** — Slither emits the exact same 81 generic warnings on clean, vulnerable, and control suites alike, while Semgrep emits 84 to 87 gas and style alerts, actually producing *more* alerts on our safe inline-`require` controls `C01`–`C03`!
>
> Next, our **Slither-Modifier heuristic** achieves **83.3% TPR** — missing `V05` role confusion and `V10`'s missing ONCHAINID check — while suffering **100% FPR** on the 3 benign controls.
>
> Fourth, we ran **live zero-shot Google Gemini (`gemini-3.5-flash-lite`)** via strict live API calls with zero fallbacks. It is significantly stronger at **91.7% TPR**, yet it still **misses `V10`**, **falsely flags `C01`'s valid inline `require(msg.sender == owner())`** (33.3% FPR), and exhibits non-determinism across models — `gemini-3.6-flash` missed `V05` on one trial. And crucially, look at the third bar cluster: **all four external baselines produce 0% formal reachability proofs**.
>
> Only **PrivilegeRWA** — the green bars — achieves **100% TPR, 0% FPR, and 100% formal exploit proofs**. Next, let's prove what happens when we place that *exact same live Gemini model* inside our LEMUR + SpecGen + Z3 verification loop."

### Technical Backup Notes
| System / Baseline | Part A AC TPR (12) | Part A Control FPR (3) | Precision | Formal Exploit Proofs |
| :--- | :---: | :---: | :---: | :---: |
| **PrivilegeRWA (Ours)** | **100.0% (12/12)** | **0.0% (0/3)** | **100.0%** | **12/12 PyEVM + 12/12 Forge + 12/12 Halmos** |
| **Live Zero-Shot Gemini (`gemini-3.5-flash-lite`)** | 91.7% (11/12; misses `V10`) | 33.3% (1/3; flags `C01`) | 91.7% | 0% |
| **Slither-Modifier (`only*`)** | 83.3% (10/12; misses `V05`, `V10`) | 100.0% (3/3) | 76.9% | 0% |
| **Stock Slither CLI (`v0.11.6`)** | 0.0% AC (81 alerts/suite) | 100.0% (81 alerts/ctrl) | 0.0% | 0% |
| **Semgrep CLI (`v1.187.0`, `p/smart-contracts`)** | 0.0% AC (84–87 lint/suite) | 100.0% (86–87 alerts/ctrl) | 0.0% | 0% |

---

## Slide 12: Empirical LLM Soundness — Stress Test & Live Gemini Verification
* **Target Time:** `1:00` | **Visual Cue:** Point to the two bar pairs on the chart: Amber (Raw LLM) $\to$ Green (100% Z3-Certified) & Red (0.0% Leakage).

> **Speaker Script:**
> "A fair question in formal methods is: *how do we prove empirically that LLM mistakes can never slip through PrivilegeRWA?* We tested this under **two independent regimes**.
>
> First, on the left, our **7-Fault Adversarial Stress Test** deliberately injects seven realistic LLM failure modes across all 45 Part A functions — copying `agent` on `setIdentityRegistry`, hallucinating `"superadmin"`, dropping `identityRegistry.identity`, and marking `addAgent` non-sensitive. Raw unverified LLM validity drops to **84.4%** with 15.6% error leakage. Inside PrivilegeRWA, Z3 catches **all 7 faults** — 2 are repaired in Phase 1 via `<Guidance>` and 5 in Phase 2 via SpecGen mutations — bringing certification to **100%** with **0.0% leakage**.
>
> Second — and even more compelling — on the right, we ran **live `gemini-3.5-flash-lite` inside PrivilegeRWA** across 15 core functions spanning AutoSpec layers `L0` to `L2` on `V05` (15/15 live API calls in 22.2 seconds). Raw Gemini got **14 out of 15 (93.3%)** right on the first try, slipping on `TREXToken.pause` by omitting `owner` from the `POL-PAUSE-01` union. Our Z3 verifier automatically intercepted that error, `SpecGenMutator` repaired it via `M_ROLE_SUB` (score `0.90`) to **15/15 (100%) Z3-certified**, and downstream detection hit **9/9 exact verdicts** — fixing *both* `V10` and `C01` that raw zero-shot Gemini got wrong! Now let's move to the real-world production standard: Official ERC-3643 v4.1.3."

### Technical Backup Notes
* **Live Gemini Core-15 Telemetry (`live_gemini_benchmark.json`):** `15/15` strictly live API calls, `0` failed calls, `0` silent fallbacks, `22.18 s` total LLM latency (`75.8 s` end-to-end with Slither + Z3), `14` direct Z3 pass, `1` Phase-2 `M_ROLE_SUB` repair (`TREXToken.pause`), `0` fallback backtracks, `9/9` downstream suites exact (`V01`, `V02`, `V05`, `V07`, `V10`, `V12`, `C01`, `C02`, `C03`).

---

## Slide 13: Real-World Audit — Official ERC-3643 v4.1.3 Production Suite (Part B)
* **Target Time:** `0:50` | **Visual Cue:** Left card = unmodified repo overview; Right card = `O01`–`O05` head-to-head results.

> **Speaker Script:**
> "To prove PrivilegeRWA works on real institutional production code and not just a clean teaching suite, we audited the **completely unmodified Official ERC-3643 v4.1.3 repository** — 9 multi-file upgradeable contracts compiled with `solc 0.8.17 --optimize`, OpenZeppelin `v4.8.3`, and real `@onchain-id/solidity` contracts.
>
> On the right, across our **5 official multi-file production variants (`O01`–`O05`)**, PrivilegeRWA achieves **5/5 (100%)** detection, **5/5** live `py-evm` exploits, and **5/5** 4-gate CEGIS patches. In contrast, Stock Slither CLI and Semgrep again score **0/5** amid 294 and 326 noise alerts, while both Slither-Modifier and Live Zero-Shot Gemini drop to **4/5 (80%)**, missing `O02` where `Token.setIdentityRegistry` was weakened to a custom `onlyOwnerOrAgent` modifier.
>
> Even more exciting, when we ran PrivilegeRWA on the **completely unmodified** official v4.1.3 code, it surfaced **two real upstream security findings** — both confirmed live on `py-evm`. Let's examine each one in detail over the next two slides."

### Technical Backup Notes
* **Official Variants (`O01`–`O05`) PyEVM Gas:** `O01` `129,291 gas` (2 Tx); `O02` `116,313 gas` (2 Tx); `O03` `29,240 gas` (1 Tx); `O04` `33,084 gas` (1 Tx); `O05` `45,372 gas` (1 Tx).
* **Pinned Upstream Repo:** `github.com/ERC-3643/ERC-3643`, tag `4.1.3`, commit `b6c5fabf`.

---

## Slide 14: Upstream Bug 1 — `Token.recoveryAddress` Missing ONCHAINID Binding
* **Target Time:** `1:05` | **Visual Cue:** Read clockwise: Top-Left (Root Cause) $\to$ Top-Right (Live `py-evm` PoC) $\to$ Bottom-Left (Honest Threat Model) $\to$ Bottom-Right (4-Gate CEGIS Patch).

> **Speaker Script:**
> "Here is **Upstream Finding 1**, located in unmodified official `contracts/token/Token.sol`, lines 297 to 322.
>
> When an investor loses their wallet, `recoveryAddress(_lostWallet, _newWallet, _investorOnchainID)` is supposed to migrate their shares to a new wallet belonging to the *same verified real-world ONCHAINID*. Look at what the official code checks: it verifies that `_newWallet` is a management key on the caller-supplied `_investorOnchainID` contract — **but it NEVER checks that `_lostWallet` actually belongs to `_investorOnchainID`!**
>
> On the top right, we deployed the unmodified official suite with real `@onchain-id/solidity` `Identity` contracts onto `py-evm`. A single transaction (`141,359 gas`, block 28) from an operational Agent passing `victim`'s wallet alongside a completely unrelated `attackerOnchainID` drained all **1,000 real tokens**, deleted `victim`'s identity, and emitted a legitimate `RecoverySuccess` event.
>
> To be completely precise about the threat model — bottom left — because `recoveryAddress` is `onlyAgent`, this is not an unauthenticated theft; it requires a compromised or rogue Agent, or an operational mistake pasting the wrong ONCHAINID. Even so, it violates ERC-3643's core on-chain wallet-recovery invariant, and **every single one of our 4 external baselines — Stock Slither, Semgrep, Slither-Modifier, and Live Gemini — completely missed it**.
>
> Bottom right: PrivilegeRWA caught it automatically via `POL-REC-01` and synthesized the exact 4-line `require` patch shown here, passing all 4 CEGIS gates including **5/5 official functional regression tests**. Now let's look at Upstream Finding 2."

### Technical Backup Notes
* **Exact Source Locus:** `contracts/erc3643_official/contracts/token/Token.sol#L297-L322`.
* **Live `py-evm` Receipt:** `tx_hash = 0xb8dfcd39fc1df28ee302d8990a82a4634c182770d5d46efe850d76b686b93a26`, `block_number = 28`, `gas_used = 141,359`, `victim_stored_onchain_id = 0x82c839Fa4a41E158f613EC8A1A84Be3c816D370F` $\neq$ `attacker_onchain_id = 0x060cc26038E69D73552679103271eCA6E37D4CE6`.
* **Verified Unified Diff:** [reports/patches_official/Patch_OfficialERC3643Suite_recoveryAddress.diff](reports/patches_official/Patch_OfficialERC3643Suite_recoveryAddress.diff).

---

## Slide 15: Upstream Bug 2 — Bare Upgradeable Implementation `init()` Front-Run
* **Target Time:** `0:55` | **Visual Cue:** Read clockwise: Top-Left (6 Affected Contracts) $\to$ Top-Right (Live `py-evm` PoC) $\to$ Bottom-Left (Honest Threat Model) $\to$ Bottom-Right (OpenZeppelin Hardening Fix).

> **Speaker Script:**
> "**Upstream Finding 2** affects all **six** unmodified upgradeable logic contracts in official ERC-3643 v4.1.3: `Token`, `IdentityRegistry`, `IdentityRegistryStorage`, `TrustedIssuersRegistry`, `ClaimTopicsRegistry`, and `ModularCompliance`.
>
> Each contract exposes an `external init(...) initializer` function that checks `owner() == address(0)`, **but none of them include OpenZeppelin's `constructor() { _disableInitializers(); }` lock**. Because proxy deployments only initialize the *proxy's* storage, the underlying bare implementation contract remains uninitialized with `owner() == address(0)`.
>
> On the top right, our live `py-evm` PoC confirms that any unprivileged public caller (`0x1efF..A718`) can call `Token.init(...)` directly on the bare implementation (`222,026 gas`, block 31) and immediately seize `owner()`.
>
> Again, let's be transparent about severity: seizing `owner()` on the bare implementation does *not* directly drain an already-initialized `TokenProxy`, since v4.1.3 has no `selfdestruct` or `delegatecall` backdoor. However, OpenZeppelin explicitly classifies uninitialized implementations as an upgradeable-proxy security hardening flaw — it breaks off-chain trust and explorer checks, exposes non-atomic proxy deployments to front-running, and becomes critical if future upgrades introduce `delegatecall`. Adding the 2-line `_disableInitializers()` constructor lock on the bottom right cleanly eliminates the issue across all six contracts. Next, let's look at our interactive dashboard and demo workflow."

### Technical Backup Notes
* **Exact Source Locus:** `contracts/erc3643_official/contracts/token/Token.sol#L100-L115` (and parallel `init()` functions in the other 5 upgradeable logic contracts).
* **Live `py-evm` Receipt:** `tx_hash = 0xb3a6a607d7be5fddd48be94ff1a085a20d99ddc837ef889d643b826194393b7f`, `block_number = 31`, `gas_used = 222,026`, `bare_implementation_owner: 0x0000...0000 → 0x1efF47bc3a10a45D4B230B5d10E37751FE6AA718`.
* **Policy Rule:** Flagged cleanly via `POL-INIT-01` with `0` false positives on legitimate `TREXFactory` proxy deployments.

---

## Slide 16: Interactive Security Dashboard & Live Demo Workflow
* **Target Time:** `0:45` *(or +2 min if doing live browser demo)* | **Visual Cue:** Walk through the 4 workflow steps; switch to `http://127.0.0.1:8000` if live-demoing.

> **Speaker Script:**
> "Finally, to make all of these formal artifacts actionable for real smart-contract auditors, **Module 5** provides an interactive **FastAPI + Mermaid.js Web Security Dashboard** alongside a fully reproducible CLI.
>
> An auditor simply selects any suite — `TREXSuite`, any Part A variant `V01`–`C03`, or the Official ERC-3643 v4.1.3 suite — inspects the interactive Mermaid Privilege Graph where vulnerable entry points and BFS attack chains are highlighted in red, drills directly into the Z3 BMC proof or 19-guard Unsat Core alongside live `py-evm` receipts and Foundry/Halmos harnesses, and exports the 4-gate verified unified `.diff` patch and Markdown audit report in one click. Every benchmark number in this talk is 100% reproducible via the CLI commands shown at the bottom."

### Live Demo Choreography & Commands (If Switching to Terminal / Browser)
```bash
# Launch FastAPI + Mermaid.js Interactive Security Dashboard
.venv/bin/python -m privilegerwa dashboard --port 8000

# Run Part A & Part B Evaluations
.venv/bin/python -m privilegerwa evaluate
.venv/bin/python -m privilegerwa evaluate-official

# Reproduce All External Established Baselines (Stock Slither, Semgrep, Foundry, Halmos, Live Gemini)
.venv/bin/python scripts/benchmark_external_baselines.py --semgrep
.venv/bin/python scripts/benchmark_foundry_halmos.py
.venv/bin/python scripts/benchmark_live_gemini.py gemini-3.5-flash-lite
```
* **Suggested 60-Second Browser Click Path:** (1) Select `V07_UnprotectedBindIdentityRegistry` $\to$ show 3-Tx BFS chain & Z3 BMC $k^*=3$ trace; (2) Switch to `C01_InlineRoleGuardsControl` $\to$ show 0 findings & 19-guard Z3 Unsat Core; (3) Open Official ERC-3643 v4.1.3 tab $\to$ show `Token.recoveryAddress` `py-evm` receipt & verified 4-line `.diff`.

---

## Slide 17: Final Clearance Criteria Scorecard & Closing
* **Target Time:** `0:40` | **Visual Cue:** Let the green 9-row clearance table sit clearly on screen as you wrap up and invite questions.

> **Speaker Script:**
> "To summarize, this final scorecard maps every requirement of `Project2.pdf` and our COL862 formal-methods extensions to verified results:
>
> We achieved **100% ground-truth role recovery** (`26/26` on Part A, `45/45` with 0 FPs on Official ERC-3643 v4.1.3), **100% TPR and 0% FPR** across all 20 benchmark variants, **12/12 real Foundry, Halmos Z3, and live `py-evm` exploit proofs**, **0.0% hallucination leakage** across both our 7-fault stress test and a live Google Gemini neuro-symbolic run, **18/18 4-gate CEGIS verified patches**, and **two live-confirmed upstream findings** on the unmodified official ERC-3643 v4.1.3 production standard — outperforming all four established external baselines.
>
> Thank you very much! I would be happy to take any questions."

---

## Complete Viva & Cross-Examination Q&A Cheat Sheet (8 High-Yield Questions)

1. **Q: Why did Stock Slither CLI (`v0.11.6`) and Semgrep CLI score 0% on access-control detection?**
   * **A:** Off-the-shelf static analyzers lack RWA domain governance semantics—they cannot distinguish which state writes belong to `owner` vs. `agent` vs. `bound_identity_registry`, nor know that `recoveryAddress` requires an ONCHAINID equality check. Consequently, Slither CLI outputs **81** (Part A) / **294** (Part B) identical generic alerts on clean and vulnerable suites alike, and Semgrep outputs **84–326** gas/style lint alerts (even *more* alerts on safe inline-`require` controls `C01`–`C03`).

2. **Q: Why isn't a live frontier LLM (`gemini-3.5-flash-lite` / `gemini-3.6-flash`) sufficient on its own?**
   * **A:** Three empirical reasons: (1) Zero-shot `gemini-3.5-flash-lite` missed `V10`, falsely flagged `C01`, missed official `O02` (`onlyOwnerOrAgent`), and completely missed the unmodified official `Token.recoveryAddress` flaw. (2) Unverified LLMs are stochastically non-deterministic (`gemini-3.6-flash` returned `[]` on `V05` in one trial). (3) Standalone LLMs emit **0% formal proofs** or verified patches. Wrapping the *exact same* live Gemini model inside PrivilegeRWA's LEMUR + SpecGen + Z3 loop caught its slip on `TREXToken.pause` and delivered **100% accuracy and 0.0% leakage**.

3. **Q: How does your Z3 Theory-of-Arrays BMC work, and what does the 19-guard Unsat Core actually prove?**
   * **A:** We encode the 6 Solidity mappings (`_agents`, `_boundIdentityRegistries`, `_balances`, `_frozen`, `_identities`, `_trustedIssuers`) using McCarthy's SMT `Select`/`Store` array axioms and unroll $B_k = I(s_0) \land \bigwedge_{t=0}^{k-1} T(s_t, \text{tx}_t, s_{t+1}) \land \neg \phi_{\text{safe}}(s_k)$ for $k \in \{1, 2, 3\}$. When `SAT`, Z3 finds the exact shortest attack bound ($k^*=1, 2, 3$). When `UNSAT` (benign controls `C01`–`C03` and all 12 patched suites), `assert_and_track` extracts a **minimal 19-assertion Unsat Core** (12 on-chain guards + 5 initial-state facts + 2 adversary/action bounds), proving mathematically that no 1-, 2-, or 3-transaction attack exists—and dropping *even one* of those 12 guards flips `UNSAT` to `SAT`.

4. **Q: What is the difference between your Foundry tests and your Halmos checks?**
   * **A:** Foundry (`forge 1.10.1`) runs concrete unit tests (`test_Exploit_*`) using one hardcoded attacker address (`0xBAD`), confirming **12/12** exploits + **3/3** benign control reverts in avg `445.6 ms`. Halmos (`0.3.3 --solver z3`) symbolically executes the compiled EVM opcodes with an unconstrained `BitVec(160)` parameter `address symbolicCaller` (representing all $2^{160}$ Ethereum addresses simultaneously), asking Z3 to synthesize a concrete counterexample (e.g., `0x1b0322f048da4bfb862ac19152d0faf1e79b504e` on `V02`), confirming **12/12** symbolic counterexamples in avg `906.0 ms`.

5. **Q: How do you prove that CEGIS patches don't break legitimate RWA operations (e.g., trivial `revert()` patches)?**
   * **A:** Every candidate patch (deduplicated via AutoCodeRover AST spans and ranked by minimality cost $C(y)$) must clear all **4 soundness gates**: (1) `solc` compile, (2) Slither 0 findings + Z3 Theory-of-Arrays BMC `UNSAT` with a 19-guard Unsat Core, (3) `py-evm` replay of the exploit now reverts, and (4) **5/5 legitimate `py-evm` functional regression tests** (`owner` config, `agent` `registerIdentity`/`forcedTransfer`/`recoveryAddress`, verified investor `transfer`) pass. Any trivial `revert()` fails Gate 4 immediately.

6. **Q: Why did Slither-Modifier produce 11 false positives on Official ERC-3643 v4.1.3 while PrivilegeRWA had 0?**
   * **A:** Official ERC-3643 relies heavily on **transitive internal-call authorization** (6 `Token.batch*` loops calling `onlyAgent` helpers internally; `bindIdentityRegistry`, `unbindIdentityRegistry`, and `addAndUseTREXVersion` calling `onlyOwner` helpers internally) plus Solidity 0.8 **custom-error inline guards** (`if (...) revert OnlyAdminCall();` in `TREXGateway.addDeployer`). PrivilegeRWA resolves `SlithIR InternalCall` edges transitively and verifies CFG-dominating guards, hitting **45/45 (100%) with 0 FPs**.

7. **Q: Are the two upstream ERC-3643 v4.1.3 findings critical zero-days?**
   * **A:** We frame their severity accurately and conservatively: Finding 1 (`Token.recoveryAddress`) is a **Medium/High missing on-chain invariant** under a compromised/erroneous Agent threat model (violates ERC-3643's same-ONCHAINID wallet-recovery guarantee while emitting `RecoverySuccess`, and was missed by all 4 external baselines). Finding 2 (`init()` omitting `_disableInitializers()`) is a **Low/Medium upgradeable-proxy hardening flaw** across all 6 logic contracts (seizes bare implementation `owner()`, does not directly drain an initialized `TokenProxy`, but matches OpenZeppelin's upgradeable hardening advisory).

8. **Q: What are the honest limitations and next steps for PrivilegeRWA?**
   * **A:** Three clear boundaries: (1) Z3 BMC is bounded at $k \le 3$ transactions; extending to unbounded inductive invariants ($k$-induction / CHC) is natural future work. (2) Axioms `Ax2`–`Ax4` depend on an ERC-3643 `governance_policy.json`; supporting other regulated standards (ERC-1400, ERC-7518) requires authoring their domain policy schemas. (3) Free-tier API quotas scoped our live Gemini neuro-symbolic run to 15 core functions across `L0`–`L2` (`9/9` downstream verdicts); with paid/local inference, the same loop runs end-to-end across all 109 official functions.
