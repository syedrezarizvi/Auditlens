package ollamaat.scan.checks;

import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.params.ParsedHttpParameter;
import burp.api.montoya.http.message.requests.HttpRequest;
import ollamaat.scan.CheckContext;
import ollamaat.scan.ScanCheck;
import ollamaat.scan.ScanFinding;
import ollamaat.scan.Signatures;

import java.util.ArrayList;
import java.util.List;

/**
 * CRLF / HTTP response-header injection detector. If a parameter's value is copied into a response header
 * (typically {@code Location} on a redirect, or {@code Set-Cookie}), a carriage-return/line-feed in that value
 * lets an attacker inject new headers — the basis of response splitting, header-based reflected XSS and
 * cookie fixation. The probe inserts {@code CR LF} followed by a single benign marker header and then checks
 * whether that marker comes back as a <em>real, separate response header</em>. Only redirect/URL-like parameter
 * names are tested, to keep the check targeted and low-noise.
 *
 * <p>The injected header is inert ({@code X-Oat-Crlf: &lt;marker&gt;}); nothing is cached, poisoned or persisted.
 * Detection requires the marker to appear as a parsed header name/value, not merely echoed in the body, so a
 * reflected-but-not-split value does not trigger a false positive.</p> */
public final class CrlfInjectionCheck implements ScanCheck {
    private static final String HEADER = "X-Oat-Crlf";

    public String id() { return "crlf-injection"; }
    public String name() { return "CRLF / HTTP response header injection"; }
    public String description() { return "On redirect/URL-like parameters, injects CRLF + a benign marker header and checks whether it becomes a real response header."; }
    public boolean passiveOnly() { return false; }

    public List<ScanFinding> run(HttpRequestResponse baseline, CheckContext ctx) {
        List<ScanFinding> out = new ArrayList<>();
        if (!baseline.hasResponse()) return out;

        for (ParsedHttpParameter p : ParamUtil.mutable(baseline, ctx)) {
            if (ctx.cancelled()) break;
            if (!Signatures.REDIRECT_PARAM.matcher(p.name()).find()) continue;

            String marker = Signatures.marker();
            // Raw CR LF in the value; ParamUtil percent-encodes it to %0D%0A on the wire. A server that is
            // vulnerable decodes it back to a real line break and emits our marker as its own header.
            String payload = p.value() + "\r\n" + HEADER + ": " + marker;
            HttpRequest req = ParamUtil.withValue(baseline, p, payload);
            var r = ctx.send(req, "CRLF probe on '" + p.name() + "' at " + baseline.request().url());
            if (!r.ok()) continue;

            boolean split = false;
            for (HttpHeader h : r.rr().response().headers()) {
                if (h.name().equalsIgnoreCase(HEADER) || (h.value() != null && h.value().contains(marker))) { split = true; break; }
            }
            if (split) {
                String ref = ctx.evidence.addAgent(r.rr());
                out.add(ScanFinding.of(id(), "CRLF / response header injection via '" + p.name() + "'", "high", "firm",
                        baseline.request().url(),
                        "A carriage-return/line-feed injected into parameter '" + p.name() + "' produced a new, attacker-controlled response "
                                + "header (`" + HEADER + ": " + marker + "`). This proves HTTP response header injection: an attacker can inject "
                                + "arbitrary headers (e.g. Set-Cookie for session fixation, or a split body for header-based XSS) and, on a cacheable "
                                + "response, poison the cache for other users. Only a benign marker header was injected here.",
                        "Reject or strip CR (0x0D) and LF (0x0A) from any user input that is written into a response header; prefer the framework's "
                                + "header API (which rejects embedded line breaks) over manual string concatenation; URL-encode values placed into the "
                                + "Location header.",
                        List.of(ref)));
            }
        }
        return out;
    }
}
