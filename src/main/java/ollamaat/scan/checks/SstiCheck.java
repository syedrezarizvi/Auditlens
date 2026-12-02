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
 * Server-side template injection detector. Injects a harmless arithmetic expression wrapped in the delimiters
 * of the common template engines ({@code {{ }}}, {@code ${ }}, {@code #{ }}, {@code <%= %>}, {@code *{ }},
 * {@code @( )}) and reports only when the server returns the <em>product</em> while the literal expression does
 * <em>not</em> appear — i.e. the template engine evaluated the expression rather than echoing it as text.
 *
 * <p>Accuracy guards against a coincidental number match: the operands are large and specific, so their product
 * ({@value #PRODUCT}) is a seven-digit value that is extremely unlikely to occur naturally; the product must be
 * absent from the baseline response; and the raw {@code A*B} expression must be absent from the probe response
 * (its presence would mean plain reflection, i.e. a potential XSS sink, not evaluation). The expression only does
 * multiplication — it never calls a function, reads a variable or touches the environment.</p> */
public final class SstiCheck implements ScanCheck {
    // Distinctive operands: 2083 * 2089 = 4351387. Both primes, product is a specific 7-digit number.
    private static final int A = 2083, B = 2089;
    private static final String PRODUCT = String.valueOf((long) A * B); // "4351387"
    private static final String EXPR = A + "*" + B;

    /** Delimiter templates for the common engines; %s is the raw A*B expression. */
    private static final List<String> TEMPLATES = List.of(
            "{{%s}}",     // Jinja2, Twig, Nunjucks, Angular
            "${%s}",      // FreeMarker, JSP EL, Thymeleaf (standard), Velocity-ish
            "#{%s}",      // Ruby ERB-ish / Thymeleaf (n-expr) / JSF EL
            "<%%= %s %%>", // ERB, EJS (literal "<%= A*B %>")
            "*{%s}",      // Thymeleaf selection
            "@(%s)");     // Razor (.NET)

    public String id() { return "ssti"; }
    public String name() { return "Server-side template injection (expression evaluation)"; }
    public String description() { return "Injects a harmless arithmetic expression in common template-engine delimiters and reports only when the server returns the evaluated product."; }
    public boolean passiveOnly() { return false; }

    public List<ScanFinding> run(HttpRequestResponse baseline, CheckContext ctx) {
        List<ScanFinding> out = new ArrayList<>();
        if (!baseline.hasResponse()) return out;
        // If the product already appears in the baseline, we can't distinguish evaluation from pre-existing content.
        if (baseline.response().bodyToString().contains(PRODUCT)) return out;

        for (ParsedHttpParameter p : ParamUtil.mutable(baseline, ctx)) {
            if (ctx.cancelled()) break;
            for (String tpl : TEMPLATES) {
                if (ctx.cancelled()) break;
                String marker = String.format(tpl, EXPR);
                HttpRequest req = ParamUtil.withValue(baseline, p, p.value() + marker);
                var r = ctx.send(req, "SSTI probe on '" + p.name() + "' at " + baseline.request().url());
                if (!r.ok()) continue;
                String body = r.rr().response().bodyToString();
                // Evaluated: product present, raw expression absent (absent expression rules out plain reflection).
                if (body.contains(PRODUCT) && !body.contains(EXPR)) {
                    String ref = ctx.evidence.addAgent(r.rr());
                    out.add(ScanFinding.of(id(), "Server-side template injection via '" + p.name() + "'", "high", "firm",
                            baseline.request().url(),
                            "Parameter '" + p.name() + "' is evaluated by a server-side template engine. The probe `" + marker
                                    + "` was returned as `" + PRODUCT + "` (the arithmetic result of " + EXPR + "), and the literal expression did "
                                    + "not appear in the response — proving the engine evaluated the input rather than echoing it. Depending on the "
                                    + "engine, this commonly escalates to remote code execution. The probe performed arithmetic only; confirm the "
                                    + "engine and escalation path with the ssti-testing skill (send the request to Repeater).",
                            "Never place user input inside a template that is then compiled/evaluated; pass user data only as rendering context/"
                                    + "variables to a pre-compiled template; where a templating feature must be user-facing, use a sandboxed, "
                                    + "logic-less engine and an allow-list of permitted expressions.",
                            List.of(ref)));
                    return out; // one confirmed sink is enough; SSTI is high-signal and we avoid extra probes
                }
            }
        }
        return out;
    }
}
