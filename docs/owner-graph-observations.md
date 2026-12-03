# Dataset-bound graph and run observations

The additive `owner.runtime-query.v1` operations `version.graph` and
`run.observation` are narrow read channels, separate from v1 `version.get` and
`run.get`. The receiver verifies current native evidence, replay context and the
signed expected store+dataset epoch in the same transaction as canonical reads.
They are default denied unless explicitly admitted by the native descriptor:
`runtime.version.graph.v1` (opcode `0x6D`, resource `versions/<id>/graph`) and
`runtime.run.observation.v1` (`0x6E`, `runs/<id>/observation`).

`version.graph {pin}` returns the exact pin, source revision, receiver observation
time, store/epoch/activation observation and a hash-bound closed topology:
`{schema:'runtime.execution-graph.v1',nodes:[{step_id,depends_on}],roots,topological_order}`.
The receiver verifies the full retained compiled hash and process/version
association. It does not substitute the active version or expose source literals,
inputs, outputs, capability details, resource addresses or executable bindings.

`run.observation {run_id,expected_run_version:null|positiveInteger,pin}` returns
canonical Run ID/version/state and each pinned step's ID/version/state/current
Attempt reference/count/fence, with receiving time and store/pin observations.
A supplied version must match; null requests the current canonical observation.
Run pin association and every expected step's run association are checked.
Known steps are fetched by their exact keys without scanning other Runs.
This is status evidence, not all-Attempt settlement or a review/closure proof.
The separate effect-settlement channel remains mandatory for replacement safety.

The public SDK validates closed fields, full expected dataset/pin/run association,
unique canonical step IDs, topology ordering/dependencies/roots and graph hash.
Activation is a separately pinned adapter observation, not an additional atomic
mutation precondition. There are no input/output proxy fields or raw event cursors.
Existing Runtime v1 command, result and retry bytes are unchanged. Disposable
loopback CLI/SDK tests qualify the new public port; production secS descriptors
and native helper operation admission still require deployment qualification.
