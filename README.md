# ZSandbox Go SDK

When reconciling a preview opening, a `*client.SandboxError` with status 404
and code `client.CodePreviewNotCreated` confirms the job ended without
creating that preview. Clear only the matching pending request. Other 404
responses cannot confirm this outcome.

The public tenant client is available at `github.com/terraform-zstack-modules/zsandbox-sdk-go/pkg/client`. It preserves request keys, receipt reconciliation, execution cursors, and verified file streaming from the compatible ZSVirt client. Existing applications can keep their original module version and import.

Run `scripts/sdkgen install` and `scripts/verify` in the SDK repository. The default local comparison pins the OpenAPI snapshot from the previously published `github.com/terraform-zstack-modules/zsvirt-sdk-go v0.1.0`. CI reads the comparison from the pull request target or previous push commit. Initial branch and manual workflows use the protected `SANDBOX_RELEASE_BASELINE_SHA256` repository variable, whose value comes from the original release snapshot.

Use the service's verified tenant contract and policy export when refreshing the generated code. Set `SDK_CONTRACT_BASELINE_FILE` together with `SDK_CONTRACT_BASELINE_SHA256` for an explicitly trusted comparator. A breaking change requires approval signed by the protected release key, bound to the old and new digests and a validity period. Run `scripts/test-contract-gate` to exercise the default gate against regenerated incompatible contracts.

Export from the service with `python3 build/export-tenant.py <new-directory>`. Copy its OpenAPI, operations, baseline metadata and manifest into `generator/`, and its policy files into `internal/contractpolicy/`. Run `scripts/sdkgen generate` and set `SDK_SERVICE_EXPORT_DIR` to that export when running `scripts/verify`. Verification checks the manifest and operation inventory alongside the generated Go code. The published release comparator remains at `generator/release-baseline.openapi.json`.

Use OpenPythonSession, EvaluatePythonSession and ClosePythonSession with the opening execution ID and a separate stable key per intent. Reuse the key and identical arguments after a lost response. FileTransfer accepts begin, status, chunk, commit and abort actions. Keep the transfer ID across retries. ResumeUpload reads a seekable source and ResumeDownload needs a private seekable staging file opened for reading and writing without append mode. After a short write, retry with the same transfer ID and file. Complete chunks are retained, the partial chunk is overwritten, and the full digest is verified. Only publish the file after ResumeDownload succeeds.

PublishArtifact, GetArtifact, DownloadArtifact and ChangeArtifactAccess use the same tenant client. DownloadArtifact returns verified bytes. Keep credentials outside the sandbox and use a fresh token source for each identity.

## Workspace operations

Use `SubmitWorkspace(ctx, key, intent)` once and keep the original key. Inspect `WorkspaceOperation(ctx, key)` after Pending or WorkspaceUnknown. Applied confirms the requested action. Use `Workspace(ctx, id)` to read the current lease, deadline version and retained versions. A restored Sandbox has a new ID. Submit a renewal explicitly with the current sandboxId, lease, deadlineVersion and the requested extension in ttlSeconds.

## Inventory and diagnostics

Check the `inventoryQuery` feature before sending extended inventory filters. Use `InventoryQuery.SandboxID` for exact matches and set `Sort` and `Order` to pointers to `InventorySort("expiresAt")` and `InventoryOrder("asc")` for the earliest expiry. The default is newest creation first. Keep the same order and filters on subsequent cursor pages. Per-row action hints and the page creation hint reflect a past observation. Missing or unknown hints never grant permissions.

Check `diagnosticTail` before requesting the extended diagnostic filters. Use the optional `Generation`, `ExecutionID` and `After` pointers on LogQuery, LifecycleQuery and ExecutionQuery. Keep a fixed half-open UTC interval to reproduce a historical failure. Omit the end when following new entries. For older pages use nextCursor as cursor. To read newer entries, send the first page's watermark as after without a cursor and keep all filters unchanged. Continue with the returned watermark while hasMore is true. Sequence is a decimal string scoped to a sandbox and feed. Treat expired or truncated results as incomplete.

Use `Capabilities(ctx)` to check availability. Existing `List` and `CreateWithOptions` keep their original paths. Use `CreateLabeled(ctx, options, map[string]string{"team":"qa"}, key)` for labelled sandboxes. On an ambiguous acknowledgement retain the same operation, labels and key. Labels are visible to authorized users and must contain no secrets.

`Inventory(ctx, InventoryQuery{LabelKey: &keyName, LabelValue: &label})` returns a page with allocated resources and the observation time. For subsequent pages set `Cursor` to the previous `NextCursor` and preserve the other filters. Omit `Offset` when using a cursor. Read `Executions`, `Logs`, `Lifecycle` and `Network` without issuing a guest command. Only fetch output via `Execution` when required. Times in query structs use `time.Time` with an inclusive start and exclusive end.

`Metrics(ctx, id, MetricsQuery{})` returns one page. Pass a pointer to a `MetricStep` of 15, 60 or 300 seconds for a specific resolution. Use `LatestMetrics(ctx, ids)` for up to 50 distinct IDs. Unavailable values are nil. Check `Quality` and `Partial` before interpreting the numbers. `Concurrency(ctx)` reports project coverage and quota holds separately from billing. A denied or unsupported endpoint returns an error. Do not reinterpret missing data as zero or infer success from an unfamiliar state.

## Discovery

Each method returns one page. Pass the same filters and the previous `NextCursor` to continue. A directory version conflict requires restarting at the first page. A truncated scan cannot establish that a file is absent.

* `Directory(ctx, id, DirectoryQuery{Path: &relativeDir})`, `Artifacts` and `ArtifactRecipients` are scoped to a sandbox. `ArtifactInbox` lists current grants. A metadata grant does not authorize download.
* `Workspaces(ctx, WorkspacesQuery{SandboxID: &id})` reads bindings without renewal. Optionally set `DisplayName` on create only. Refresh the lease before a write.
* Use `Templates`, `Template`, `TemplateBuilds`, `TemplateBuildLogs` and `TemplateTags` to inspect versions and redacted evidence. Check `Available` before selection. The server rechecks admission. Removed tags retain their previous target. The tenant API provides no template or administration writes.

### Inspect and explicitly renew or recover a workspace

Workspace and Workspaces return optional UTC server and expiry timestamps.
Compare InstanceExpiresAt and LeaseExpiresAt separately with ServerTime. A nil
value or a zero time is unknown. LastSandboxID and LastLease describe history,
never a writable binding. Check RenewalReason (for example QUOTA or EXPIRED)
before offering renewal. Never retry a write on permission failure.

```go
w, err := c.Workspace(ctx, id)
if err != nil { return err }
ttl := int64(300)
if confirmRenew && w.Renewable != nil && *w.Renewable && w.ServerTime != nil &&
    !w.ServerTime.IsZero() && w.SandboxID != nil && w.DeadlineVersion != nil {
    op, err := c.SubmitWorkspace(ctx, renewalKey, client.WorkspaceIntent{
        Action: "renew", WorkspaceID: &id, SandboxID: w.SandboxID,
        Lease: &w.Lease, DeadlineVersion: w.DeadlineVersion, TTLSeconds: &ttl,
    })
    // Track op by renewalKey. Only Applied confirms renewal.
    return track(op, err)
}
```

After a memory wake is refused, re-read Workspace, check the chosen VersionID
and SourceSandboxID and confirm process loss. A separate explicit disk wake
uses `mode := client.WorkspaceDisk` and
`client.WorkspaceIntent{Action:"wake", Mode:&mode, WorkspaceID:&id, VersionID:&chosen, Lease:&w.Lease, TTLSeconds:&ttl}`
with a new key. Verify the replacement SandboxID and file contents.

## Inventory suggestions

Check `inventoryAssist` first. Combine up to five distinct exact keys with AND. Keep their order when continuing a cursor. Request prefix suggestions separately. The response contains at most ten visible hints. Never put secrets in metadata. On older services use one legacy label filter.

```
labels, err := client.InventoryLabels([][2]string{{"team","qa"},{"stage","demo"}})
if err != nil { return err }
page, err := c.Inventory(ctx, client.InventoryQuery{Labels:labels})
prefix := "team="
hints, err := c.Inventory(ctx, client.InventoryQuery{Suggest:&prefix})
```

## Read-only preview lookup

Use the same sandbox, execution, request key and original lifetime in seconds (120 here). This sends one lookup without reopening the preview on port 8080.

```
receipt, err := client.LookupPreview(ctx, sandboxID, originalKey, executionID, 120)
```

A closed receipt retains its preview ID. Only HTTP 404 with `PREVIEW_NOT_CREATED` confirms absence. Keep the key for `PREVIEW_UNCONFIRMED` (409), other 404 responses, denied access, cancellation and transport failures. Check access before looking up again. Never fall back to opening automatically.

## License

[Apache License 2.0](LICENSE)

To compare a directory version, use `Directory(ctx, id, DirectoryQuery{CheckVersion: &digest, Generation: &generation})` with the same path and generation as the original page. Omit paging. A result of `unknown` or an unsupported check requires manual refresh. Directory equality does not authorize writes.

For logs, lifecycle or execution history, reuse the server time and a visible sequence from the same feed and filters, e.g. `Logs(ctx, id, LogQuery{AsOf: &page.AsOf, Anchor: &event.Sequence, Direction: &direction})`. Set `direction := client.LogDirection("older")` first. Keep sequence as a decimal string. The first page includes the anchor. Keep all parameters on cursor pages, choose older or newer and omit after. Refresh from the first page if the server time expires after ten minutes.
