package ollamaat.scan.checks;

import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import ollamaat.scan.CheckContext;
import ollamaat.scan.ScanCheck;
import ollamaat.scan.ScanFinding;
import ollamaat.tools.Fmt;

import java.util.List;
import java.util.ArrayList;

/**
 * GraphQL introspection exposure detector. Modern apps frequently ship a GraphQL endpoint with introspection
 * left enabled in production, handing an attacker the complete schema — every type, field, mutation and
 * argument — which is the map for BOLA/BFLA, injection and excessive-data-exposure attacks. This runs once per
 * host: it POSTs a minimal introspection query to the common GraphQL paths and reports when the server returns
 * a {@code __schema} with a query type. The query is a read-only metadata request — it mutates nothing.
 *
 * <p>Accuracy: a match requires a 2xx JSON-ish response whose body contains both {@code "__schema"} and
 * {@code "queryType"} (the exact shape asked for), so an unrelated 200 page cannot trigger it.</p> */
public final class GraphqlIntrospectionCheck implements ScanCheck {
    /** Common GraphQL endpoint paths, tried in order; public so the engine's estimate can size this check. */
    public static final List<String> PATHS = List.of(
            "/graphql", "/api/graphql", "/v1/graphql", "/query", "/graphql/v1");

    private static final String INTROSPECTION = "{\"query\":\"{__schema{queryType{name}}}\"}";

    public String id() { return "graphql-introspection"; }
    public String name() { return "GraphQL introspection enabled"; }
    public String description() { return "Once per host, POSTs a minimal introspection query to common GraphQL paths and reports when the full schema is returned."; }
    public boolean passiveOnly() { return false; }
    public boolean perHost() { return true; }

    public List<ScanFinding> run(HttpRequestResponse baseline, CheckContext ctx) {
        List<ScanFinding> out = new ArrayList<>();
        for (String path : PATHS) {
            if (ctx.cancelled()) break;
            HttpRequest req = baseline.request()
                    .withMethod("POST")
                    .withPath(path)
                    .withBody(INTROSPECTION)
                    .withAddedHeader("Content-Type", "application/json")
                    .withAddedHeader("Accept", "application/json");
            var r = ctx.send(req, "GraphQL introspection probe at " + path);
            if (!r.ok()) continue;
            int status = r.rr().response().statusCode();
            String body = r.rr().response().bodyToString();
            String ct = Fmt.contentType(r.rr().response());
            boolean schema = body.contains("__schema") && body.contains("queryType");
            boolean jsonish = ct.contains("json") || body.stripLeading().startsWith("{");
            if (status >= 200 && status < 300 && schema && jsonish) {
                String url = req.url();
                String ref = ctx.evidence.addAgent(r.rr());
                out.add(ScanFinding.of(id(), "GraphQL introspection enabled", "medium", "firm", url,
                        "The GraphQL endpoint at " + url + " answers introspection queries: a request for `{__schema{queryType{name}}}` "
                                + "returned the schema. With introspection enabled, an attacker can download the entire API schema — every query, "
                                + "mutation, type and argument — which greatly accelerates discovery of authorization flaws (BOLA/BFLA), injection "
                                + "points and sensitive fields. Use the graphql-security skill to enumerate the schema and test the exposed operations.",
                        "Disable introspection in production (e.g. Apollo: introspection:false; graphql-java: an instrumentation that blocks "
                                + "__schema/__type); add query depth/complexity limits and per-field authorization so the schema alone is not enough to attack.",
                        List.of(ref)));
                break; // one exposed endpoint per host is enough
            }
        }
        return out;
    }
}
