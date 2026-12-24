// Runs the real index.js between a fake Kubernetes API and a fake webhook.
const test = require("node:test");
const assert = require("node:assert/strict");
const http = require("node:http");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { spawn } = require("node:child_process");

const listen = (handler) => new Promise((resolve) => {
    const server = http.createServer(handler);
    server.listen(0, "127.0.0.1", () => resolve(server));
});

const deployment = {
    apiVersion: "apps/v1", kind: "Deployment",
    metadata: { name: "app", namespace: "ns", creationTimestamp: "2026-01-01T00:00:00Z" },
    spec: { replicas: 2, selector: {}, template: { spec: { containers: [{ name: "app", image: "app:1", env: [{ name: "DB_PASSWORD", value: "hunter2hunter2" }] }] } } },
};

async function startEnricher(t, onWebhook) {
    const api = await listen((req, res) => {
        res.setHeader("content-type", "application/json");
        res.end(JSON.stringify(deployment));
    });
    const webhook = await listen(onWebhook);

    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "enricher-"));
    const kubeconfig = path.join(dir, "config.json");
    fs.writeFileSync(kubeconfig, JSON.stringify({
        apiVersion: "v1", kind: "Config", "current-context": "c",
        clusters: [{ name: "c", cluster: { server: `http://127.0.0.1:${api.address().port}` } }],
        users: [{ name: "u", user: {} }],
        contexts: [{ name: "c", context: { cluster: "c", user: "u" } }],
    }));
    const free = await listen(() => {});
    const port = free.address().port;
    await new Promise((resolve) => free.close(resolve));

    const child = spawn(process.execPath, [path.join(__dirname, "..", "index.js")], {
        env: { ...process.env, KUBERNETES_CONFIG_PATH: kubeconfig, PORT: String(port), DOWNSTREAM_WEBHOOK: `http://127.0.0.1:${webhook.address().port}/private-hook` },
        stdio: ["ignore", "pipe", "pipe"],
    });
    t.after(() => {
        child.kill("SIGKILL");
        for (const server of [api, webhook]) { server.close(); server.closeAllConnections(); }
        fs.rmSync(dir, { recursive: true, force: true });
    });
    const enricher = { child, url: `http://127.0.0.1:${port}`, output: "" };
    await new Promise((resolve, reject) => {
        for (const stream of [child.stdout, child.stderr]) {
            stream.on("data", (chunk) => {
                enricher.output += chunk;
                if (enricher.output.includes("listening")) resolve();
            });
        }
        child.on("exit", (code) => reject(new Error(`enricher exited with ${code}: ${enricher.output}`)));
    });
    enricher.sendEvent = () => fetch(`${enricher.url}/events`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ reason: "ScalingReplicaSet", involvedObject: { kind: "Deployment", name: "app", namespace: "ns" } }),
    });
    return enricher;
}

test("the webhook receives the definition with masked env values", { timeout: 30000 }, async (t) => {
    let received;
    const delivered = new Promise((resolve) => { received = resolve; });
    const enricher = await startEnricher(t, (req, res) => {
        let body = "";
        req.on("data", (chunk) => { body += chunk; });
        req.on("end", () => { res.end("ok"); received(body); });
    });

    await enricher.sendEvent();
    const body = await delivered;
    assert.ok(!body.includes("hunter2hunter2"), "raw env value reached the webhook");
    const event = JSON.parse(body);
    assert.equal(event.reason, "ScalingReplicaSet");
    assert.equal(event.definition.spec.replicas, 2);
    assert.equal(event.definition.metadata.creationTimestamp, "2026-01-01T00:00:00.000Z");
    assert.deepEqual(event.definition.spec.template.spec.containers[0].env, [{ name: "DB_PASSWORD", value: "***" }]);
});

for (const [name, onWebhook] of [
    ["is unreachable", (req) => req.socket.destroy()],
    ["returns an error", (req, res) => { res.statusCode = 500; res.end("failed"); }],
]) {
    test(`keeps running and logs no event data when the webhook ${name}`, { timeout: 30000 }, async (t) => {
        const enricher = await startEnricher(t, onWebhook);
        await enricher.sendEvent();
        while (!/Forwarding event failed/.test(enricher.output) && enricher.child.exitCode === null) {
            await new Promise((resolve) => setTimeout(resolve, 20));
        }
        assert.equal(enricher.child.exitCode, null, "enricher crashed");
        assert.equal((await fetch(`${enricher.url}/healthz`)).status, 200);
        assert.doesNotMatch(enricher.output, /DB_PASSWORD|ScalingReplicaSet|private-hook/);
    });
}
