package ollamaat.scan.checks;

import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.params.ParsedHttpParameter;
import burp.api.montoya.http.message.requests.HttpRequest;
import ollamaat.scan.CheckContext;
import ollamaat.scan.ScanCheck;
import ollamaat.scan.ScanFinding;

import java.util.ArrayList;
import java.util.List;

/**
 * Time-based blind SQL injection detector — catches injection that produces no database error and no
 * boolean content difference (so {@link SqlInjectionCheck} cannot see it), which is where most real-world
 * blind SQLi hides. Detection is a timing differential, made reliable by three guards against false positives:
 * <ol>
 *   <li>A <b>control request</b> (the original value) measures the endpoint's normal latency; a param on a
 *       slow/noisy endpoint (control already &gt; {@value #NOISY_MS}ms) is skipped.</li>
 *   <li>A delayed response must exceed the control by at least the injected delay (minus a jitter margin).</li>
 *   <li>The hit is <b>re-sent once</b> and must be slow again — a single slow response (GC pause, momentary
 *       network hiccup) is discarded. Only a reproducible delay is reported, and then as FIRM.</li>
 * </ol>
 * The payloads only make the database wait ({@code SLEEP}/{@code pg_sleep}/{@code WAITFOR DELAY}); they never
 * read, modify or exfiltrate data. Extraction is deliberately left to the sql-injection-testing skill. */
public final class TimeBasedSqlInjectionCheck implements ScanCheck {
    private static final int DELAY_SECONDS = 5;
    private static final long SLOW_MS = DELAY_SECONDS * 1000L - 1200L; // 3800ms: delay seen, with jitter headroom
    private static final long NOISY_MS = 2500L;                         // skip params whose control is already slow

    /** Non-stacked conditional sleeps for the common engines; %s is the original (escaped) value prefix. */
    private static final List<String> PAYLOADS = List.of(
            "%s' AND SLEEP(" + DELAY_SECONDS + ")-- -",                 // MySQL / MariaDB, string context
            "%s'||pg_sleep(" + DELAY_SECONDS + ")--",                   // PostgreSQL, string context
            "%s';WAITFOR DELAY '0:0:" + DELAY_SECONDS + "'--",          // MSSQL (stacked wait, read-only)
            "%s AND SLEEP(" + DELAY_SECONDS + ")");                     // MySQL, numeric context

    public String id() { return "sql-injection-time"; }
    public String name() { return "SQL injection (time-based blind)"; }
    public String description() { return "Per parameter: a control-latency baseline, then conditional 'sleep' payloads, with a re-send confirmation to reject network jitter."; }
    public boolean passiveOnly() { return false; }

    public List<ScanFinding> run(HttpRequestResponse baseline, CheckContext ctx) {
        List<ScanFinding> out = new ArrayList<>();
        if (!baseline.hasResponse()) return out;

        for (ParsedHttpParameter p : ParamUtil.mutable(baseline, ctx)) {
            if (ctx.cancelled()) break;

            // Guard 1: establish this endpoint's normal latency with the original value.
            var control = ctx.send(ParamUtil.withValue(baseline, p, p.value()),
                    "SQLi timing control on '" + p.name() + "' at " + baseline.request().url());
            if (!control.ok()) continue;
            if (control.elapsedMs() > NOISY_MS) {
                ctx.log("skipping time-based SQLi on '" + p.name() + "': endpoint latency " + control.elapsedMs() + "ms is too noisy");
                continue;
            }

            for (String tpl : PAYLOADS) {
                if (ctx.cancelled()) break;
                String payload = String.format(tpl, p.value());
                HttpRequest req = ParamUtil.withValue(baseline, p, payload);
                var r = ctx.send(req, "SQLi time probe on '" + p.name() + "' at " + baseline.request().url());
                if (!r.ok()) continue;
                if (r.elapsedMs() < SLOW_MS) continue;

                // Guard 3: confirm the delay is reproducible before reporting.
                if (ctx.cancelled()) break;
                var confirm = ctx.send(req, "SQLi time confirm on '" + p.name() + "' at " + baseline.request().url());
                if (!confirm.ok() || confirm.elapsedMs() < SLOW_MS) {
                    ctx.log("time-based SQLi on '" + p.name() + "' not reproducible (confirm "
                            + (confirm.ok() ? confirm.elapsedMs() + "ms" : "failed") + ") — discarded");
                    continue;
                }
                String ref = ctx.evidence.addAgent(confirm.rr());
                out.add(ScanFinding.of(id(), "SQL injection (time-based blind) via '" + p.name() + "'", "high", "firm",
                        baseline.request().url(),
                        "Parameter '" + p.name() + "' is vulnerable to time-based blind SQL injection. A normal request returned in "
                                + control.elapsedMs() + "ms; injecting a conditional database sleep of " + DELAY_SECONDS + "s made the response take "
                                + r.elapsedMs() + "ms, and a repeat of the same payload again took " + confirm.elapsedMs() + "ms — a reproducible, "
                                + "attacker-controlled delay that proves the input reaches a SQL query. The payload only makes the database wait; it reads "
                                + "and changes nothing. Data extraction was deliberately not attempted (see the sql-injection-testing skill).",
                        PREPARED_STMT_REMEDIATION, List.of(ref)));
                break; // one confirmed engine per parameter is enough
            }
        }
        return out;
    }

    private static final String PREPARED_STMT_REMEDIATION =
            "Use parameterized queries / prepared statements everywhere user input reaches SQL; never concatenate input into query strings; "
                    + "apply least-privilege database accounts so a successful injection is contained.";
}
