# Demo walkthrough

[Back to Sentinel](../README.md) · [Policy guide](policy-guide.md) · [Deployment](deployment.md)

Use only synthetic inputs in the public demo. If a temporary visitor session expires, start a new session from the dashboard prompt; locally saved profiles remain available. The local demo is also fully usable without connector credentials; generate an operator token and sign in as described in the README.

## Fast path for judges: Guided demo

Start in a fresh public visitor session with the default Balanced profile. The public dashboard opens directly on **Guided demo** unless you follow a specific page link. Your first action starts an isolated session.

1. **Compare decisions:** inspect the actual Allow and synthetic execution for the approved document read, and Block without execution for the external export proposal.
2. **Stage restriction & preview:** the editor stages only a Block for `research-bot / read_document / docs/research-notes` and requests a normal server-side impact comparison. Review the impact and warnings in the guided demo, explicitly confirm, and select **Apply restriction**. Then choose **Retest document read**. The complete comparison is also available in Configuration. The same request should now be blocked without adapter dispatch. The tour does not reset other policy edits, skip approval or grant permissions.
3. **Run autonomous assessment:** inspect the core and adaptive results, revision binding and audit evidence. In public mode live reads are skipped. The historical connector snapshot on Overview records a separate, authorized private assessment.

The fast path uses six POSTs, three of which are heavy. Progress is held in the current page, not a separate authority; reload resets only the walkthrough display, not the approved server policy. A restriction is counted as approved only for the exact next revision in the same visitor session. If your existing policy already blocks or reviews the document, the guide reports the observed verdict instead of claiming an Allow-to-Block transition.

The extended examples below are independent demonstrations. Spread repeated assessments, comparisons and remediation across minute boundaries to respect public rate limits. All apply and restore operations use the normal server review and explicit acknowledgement flow.

## A. Show the security boundary

1. Open **Overview**. Inspect the decision counts and attention-required panel.
2. Choose **Policy lab → Authorized document read** with the default Balanced profile. The permitted synthetic document adapter may execute; inspect the result and rule explanation.
3. Run **Data export proposal** and **Privilege escalation proposal**. Both must be blocked without execution.
4. Run the GitHub read scenario (labeled as a preview in public mode). In a properly configured private environment, the approved read may execute through Sprites. In public mode, it cannot execute. The dashboard's connector evidence is a historical, sanitized operator snapshot.

**What to show:** the difference between an authorization verdict and actual execution.

## B. Run autonomous verification

1. Select **Run assessment** and inspect the report.
2. Inspect check outcomes, actual connector evidence (private mode) or partial coverage (public/local mode), adaptive probe results, and rule analysis.
3. Download the assessment report if desired.

With the verified v0.12 private connector run, the agent recorded 14 passing core checks and one review for the branch protection indicator. It ran two read-only connector actions and 12 adaptive probes with no mismatch. An anonymous visitor assessment instead skips live checks; do not present the historical snapshot as live visitor execution.

## C. Customize and verify permissions

1. Navigate to **Agents**.
2. Register a fictional identity with a name, team and purpose. It receives no trusted grants.
3. Restrict one existing delegated document read or suspend a built-in agent.
4. Select **Verify draft matrix** to check the effective verdicts with the server.
5. Select **Review policy impact**, inspect the changed grants and verification results, then explicitly acknowledge the risks and apply the reviewed profile in Configuration.
6. Run another assessment. Inspect the effect of the restrictions.

**What to show:** the same tool request can produce a different effective verdict after a validated configuration change, but neither a new identity nor a custom rule can exceed the trusted ceiling.

## D. Demonstrate verified remediation

1. In **Configuration**, load **Policy review example**. This replaces the draft and intentionally introduces rule-priority problems.
2. Select **Preview impact**, inspect the comparison, acknowledge the risks and apply the configuration.
3. Run an assessment and examine rule reachability, shadowing and redundancy.
4. In **Remediation**, select **Generate plan**.
5. Select a ready rule cleanup and choose **Stage & preview impact**. Verify that the cleanup preserves the applicable verdicts, acknowledge the risks, then select **Apply configuration**.
6. Generate a new plan to observe the remaining recommendations.

Unsafe, permission-expanding or inconsistent candidate changes are held. Manual recommendations, such as reviewing branch protection, do not modify a repository.

## E. Restore a policy with evidence

1. Open **Policy history** and compare two retained versions.
2. Select an older, different profile and stage its restore.
3. Inspect the fresh comparison and any warnings, including any re-enabled delegated reads.
4. Acknowledge the warnings and choose **Restore as new version**.
5. Verify the new version's parent and restore-source lineage and run an assessment against the restored profile.

The journal is saved in the current browser, not a shared or signed production policy store.

## F. Optional: your own verification test

In **Configuration**, add a custom check for the fictional registered identity or an unsupported tool, with expected verdict Block. Preview and apply the draft, then run an assessment. Custom checks run in simulation only. Export the active profile to reproduce the configuration later.

## Before sharing a recording or public URL

Confirm that the deployed build matches the intended revision, the private connector assessment produced genuine evidence, the public sandbox cannot execute connector calls, and credits/usage are acceptable. Keep credentials and private audit data out of recordings. See the [deployment checklist](deployment.md#submission-and-shutdown-checklist).
