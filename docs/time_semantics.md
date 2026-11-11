# Time is evidence

TimeEvidence retains `observed_timestamp`, `source_clock`, `ingest_timestamp`, optional `known_clock_offset`, `offset_uncertainty`, `timestamp_precision`, `ordering_confidence`, provenance, and assumptions. Offset means source clock minus UTC, in seconds. Offset and precision values must be finite; uncertainty is nonnegative and precision positive.

Windows endpoint clocks default to source + sensor + machine identity (or host name, or the event when host scope is absent). Network sensors default to source + sensor. This avoids treating all endpoints behind one collector as one clock. No ingest-time ordering substitutes for missing event time.

With known offsets, the interval center is observed time minus offset. The half-width is precision/2 plus calibration uncertainty. On the same source clock the shared unknown absolute offset cancels; comparison assumes relative clock stability and uses the precision interval. Clock jumps or drift within that namespace are not detected automatically: supply appropriately scoped source_clock epochs or larger precision/calibration uncertainty. Default precision is one second and is explicitly an assumption, not a sensor guarantee. Default ordering confidence remains UNRESOLVED to expose the lack of calibration; the comparison result is conditional on the recorded clock assumptions.

Nonintersecting intervals yield DEFINITELY_BEFORE or DEFINITELY_AFTER. Intersecting intervals yield POSSIBLY_OVERLAPPING. Missing time or uncalibrated different clocks yields ORDER_UNRESOLVED. Unknown cross-clock relationships do not create temporal-nearby edges. The 60-second proximity policy compares centers only after order is resolvable; it remains a soft heuristic and may exclude uncertain boundary candidates.

A `--time-evidence` JSON mapping can supply explicit clock metadata. It cannot replace observed or ingest timestamps, must cite the event's raw reference, and is hashed into the snapshot. Calibration metadata is an asserted input with declared provenance and assumptions, not automatically measured synchronization. No sensor calibration service is implemented.

Temporal proximity is not causation. Exact process identity can connect observations whose order is unknown; the edge's time metadata preserves that uncertainty.
