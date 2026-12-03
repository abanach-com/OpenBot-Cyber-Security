# Bootstrap OpenBot Cyber Security

This prompt configures the defensive review team in **[OpenBot](https://github.com/nightly-labs/openbot)**. For the native ZIP workflow, see the [OpenBot Agent import guide](https://github.com/nightly-labs/openbot/blob/main/docs/architecture/agents.md#agent-import).

Give the setup agent read access to a reviewed checkout. Paste the block below into its chat. The setup agent needs permission to configure the destination server and access the listed skill sources.

```text
Set up the OpenBot Cyber Security team on this OpenBot server using the
reviewed checkout of https://github.com/abanach-com/OpenBot-Cyber-Security.
Use openbot-import.json as the roster and channel definition. Read it and the
referenced workspace charters and skills before making changes.

Reuse a matching OpenBot Cyber Security sidebar section and team records.
Create the section when supported. If an existing name has conflicting
configuration, report the difference and ask the operator before modifying it.

For each agent in the manifest, preserve its name, title, description, and
key correspondence. Copy its declared workspace contents under imported/
and install the declared skills for that agent. Use the reviewed checkout
or the corresponding GitHub skill folder when the skill installer requires
a URL. If the server requires manual import for workspace files, explain the
remaining step and refer to Server settings > Import. Include manifest
memories when the setup interface supports them.

Create or verify the manifest's shared channel and resolve members and lead
against the installed agents. Use the Commander as lead. Preserve routines
declared in the manifest and verify that "Monitor one local service snapshot"
is present for Iona and inactive with its declared 15-minute interval. Keep
it inactive during setup. If this setup interface cannot preserve its paused
state, use the native ZIP import route and report the remaining step.

Read back the installed roster, skills, workspace charters, channel membership,
and Iona's routine state. Verify imported/server_health.py in Iona's workspace
and imported/source_review.py in Tamsin's workspace. Report completed and
blocked items with the path or server capability involved. End after setup
verification.
```

For native ZIP setup, select Iona, Tamsin, Sable, Elin, the Commander, and the shared channel during import, or import the entire team. Verify both helper paths and the paused routine before the first assignment.

Use the [first-run commands](README.md#first-service-and-source-checks) for an approved local snapshot, an optional manual health URL, and Tamsin's local source or configuration review. Before enabling the routine, set the service label and snapshot path, confirm the polling interval and the recipient's access to Iona's chat, and follow the [notification and retest workflow](docs/WORKFLOWS.md#notification-and-retest).
