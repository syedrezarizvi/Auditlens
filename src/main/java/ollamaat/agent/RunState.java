package ollamaat.agent;

import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

/** Mutable counters/allowances for one agent run. */
public final class RunState {
    public final int runId;
    public final AtomicInteger requestsSent = new AtomicInteger();
    /** "tool|METHOD|host" keys the user approved for the rest of this run. */
    public final Set<String> allowances = ConcurrentHashMap.newKeySet();
    public volatile boolean cancelled;
    public volatile boolean allowNetwork = true;
    /** Set once the per-run request budget is reached, so the scan stops promptly instead of logging a
     *  "budget exhausted" line for every remaining probe. */
    public volatile boolean budgetHit;
    private final AtomicBoolean budgetLogged = new AtomicBoolean();

    public RunState(int runId) { this.runId = runId; }

    /** True exactly once per run — used so the budget-exhausted message is logged a single time. */
    public boolean firstBudgetBlock() { return budgetLogged.compareAndSet(false, true); }
}
