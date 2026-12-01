# A Nexus402 creator endpoint in Java

Java 17 or later and Maven. One library, Jackson, for JSON; Ed25519 is in the JDK.

A complete MCP tool endpoint. Nexus402 sends it signed `tools/call`
requests a developer has already paid for; it verifies them, runs your tool
and answers with the proof. It ships one example tool, `word_count`.

## Run it

```bash
mvn -q package

export PORT=8080
export NEXUS_REGISTERED_HOST=mcp.you.example   # the host in the URL you publish
export NEXUS_CREATOR_KEY=nx_crt_...             # shown once when you claim your handle
export NEXUS_PUBLIC_KEY=<base64>                # GET https://api.nexus402.dev/v1/signing-key
java -jar target/nexus-endpoint.jar
```

## Change it

Your tools are in `src/main/java/endpoint/Server.java`, in the tool function near the top. The other
files are the contract: the signature check, the creator-key check, the hello
and the proof. Leave them as they are.

## Make side effects idempotent

A signed request can be sent again, unchanged, for 60 seconds: the window
limits a replay, it does not stop one. If your tool changes something (sends,
buys, deletes), running the same call twice must do it once.
X-Correlation-ID is signed and different for every paid call, so record it
with the change, in one step, and skip the change if it is already there. A
developer's own retry is a new call with a new id; let the arguments name the
action if that must not repeat it either.

## Publish it

https://www.nexus402.dev/docs/creators/build-a-server/publish/

Apache-2.0; see `../LICENSE`.
