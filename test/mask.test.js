const test = require("node:test");
const assert = require("node:assert/strict");
const { maskEvent, MASK } = require("../mask");

const LAST_APPLIED = "kubectl.kubernetes.io/last-applied-configuration";
const podWith = (container) => ({ definition: { spec: { containers: [{ name: "app", ...container }] } } });
const maskArgs = (args) => maskEvent(podWith({ args })).definition.spec.containers[0].args;

test("masks every literal env value, whatever its name, and keeps names", () => {
    const env = [
        { name: "DB_PASSWORD", value: "hunter2hunter2" },
        { name: "BROKER", value: "amqp://u:p4ss@rabbit:5672" },
        { name: "LOG_LEVEL", value: "debug" },
        { name: "EMPTY", value: "" },
    ];
    for (const key of ["containers", "initContainers", "ephemeralContainers"]) {
        const event = { definition: { spec: { jobTemplate: { spec: { template: { spec: { [key]: [{ env }] } } } } } } };
        const out = maskEvent(event).definition.spec.jobTemplate.spec.template.spec[key][0].env;
        assert.deepEqual(out, [
            { name: "DB_PASSWORD", value: MASK },
            { name: "BROKER", value: MASK },
            { name: "LOG_LEVEL", value: MASK },
            { name: "EMPTY", value: "" },
        ]);
    }
});

test("keeps secret references, which hold no secret value", () => {
    const definition = {
        spec: {
            imagePullSecrets: [{ name: "regcred" }],
            volumes: [{ name: "v", secret: { secretName: "app-secret" } }],
            containers: [{
                env: [{ name: "TOKEN", valueFrom: { secretKeyRef: { name: "app-secret", key: "token" } } }],
                envFrom: [{ secretRef: { name: "app-secret" } }],
            }],
        },
    };
    assert.deepEqual(maskEvent({ definition }).definition, definition);
});

test("masks inside last-applied-configuration and keeps it valid JSON", () => {
    const manifest = { spec: { containers: [{ env: [{ name: "KEY", value: "topsecret" }] }] } };
    const out = maskEvent({ definition: { metadata: { annotations: { [LAST_APPLIED]: JSON.stringify(manifest) } } } });
    const parsed = JSON.parse(out.definition.metadata.annotations[LAST_APPLIED]);
    assert.deepEqual(parsed.spec.containers[0].env, [{ name: "KEY", value: MASK }]);
});

test("masks an unparseable last-applied-configuration entirely", () => {
    const out = maskEvent({ definition: { metadata: { annotations: { [LAST_APPLIED]: '{"env":[{"value":"topsec' } } } });
    assert.equal(out.definition.metadata.annotations[LAST_APPLIED], MASK);
});

test("masks secrets in args and commands", () => {
    assert.deepEqual(maskArgs(["--password=s3cr3t", "--port=80"]), [`--password=${MASK}`, "--port=80"]);
    assert.deepEqual(maskArgs(["--api-key", "s3cr3t", "--verbose"]), ["--api-key", MASK, "--verbose"]);
    assert.deepEqual(maskArgs(["--db", "postgres://bob:s3cr3t@db/app"]), ["--db", `postgres://bob:${MASK}@db/app`]);
    assert.deepEqual(maskArgs(["--config", '{"password":"s3cr3t","port":1}']), ["--config", `{"password":"${MASK}","port":1}`]);
    for (const script of [
        "PGPASSWORD=s3cr3t psql -h db",
        "PGPASSWORD='x s3cr3t' psql",
        'export API_TOKEN="x s3cr3t"; run',
        "password=ab,s3cr3t",
        "secretName=app,password=s3cr3t",
        'password="unterminated s3cr3t',
        "tool --token s3cr3t",
        "curl -u bob:s3cr3t http://x",
        "curl -H 'Authorization: Bearer s3cr3t' http://x",
        "redis://:s3cr3t@host",
        "mongodb://bob:a/b@s3cr3t@host",
        "https://s3cr3t@sentry.io/1",
        "https://hooks.slack.com/services/T0/B0/s3cr3t",
    ]) {
        assert.ok(!maskArgs(["-c", script])[1].includes("s3cr3t"), script);
    }
});

test("keeps variable references and ordinary args readable", () => {
    const args = ["--password=$(DB_PASSWORD)", "PASSWORD=$OTHER run", "--metrics-addr=:8080", "node server.js"];
    assert.deepEqual(maskArgs(args), args);
});

test("masks probe headers and secret-named annotations, not checksums or names", () => {
    const out = maskEvent({
        involvedObject: { annotations: { "x.io/auth-token": "abc", "checksum/secrets": "f00", "x.io/secret-name": "s" } },
        definition: { spec: { containers: [{ livenessProbe: { httpGet: { path: "/h", httpHeaders: [{ name: "X-K", value: "abc" }] } } }] } },
    });
    assert.deepEqual(out.involvedObject.annotations, { "x.io/auth-token": MASK, "checksum/secrets": "f00", "x.io/secret-name": "s" });
    assert.deepEqual(out.definition.spec.containers[0].livenessProbe.httpGet, { path: "/h", httpHeaders: [{ name: "X-K", value: MASK }] });
});

test("masks well-known token formats in event messages, keeps normal messages", () => {
    const jwt = `eyJ${"a".repeat(20)}.eyJ${"b".repeat(20)}.${"c".repeat(20)}`;
    assert.equal(maskEvent({ message: `bad ${jwt}` }).message, `bad ${MASK}`);
    const message = 'MountVolume.SetUp failed for volume "tls" : secret "app-tls" not found';
    assert.equal(maskEvent({ message }).message, message);
});

test("does not mutate its input and handles long strings quickly", () => {
    const event = podWith({ env: [{ name: "A", value: "b" }] });
    maskEvent(event);
    assert.equal(event.definition.spec.containers[0].env[0].value, "b");
    const start = Date.now();
    for (const unit of ["a", "-", "token", "://a:", '"', "eyJ", "a:", "mysql ", "echo ", "-u a", "$(", " -p", "-----BEGIN PRIVATE KEY-----"]) maskEvent({ message: unit.repeat(20000) });
    assert.ok(Date.now() - start < 5000);
});

test("keeps images and references to secrets", () => {
    const image = "ghcr.io/external-secrets/external-secrets:v0.9.0";
    const args = ["--secret-name=app-tls", "--tls-private-key-file=/certs/tls.key", "--secret-namespace", "certs", "run --token-path /var/run/t", "--client-key=/certs/tls.key", "--anonymous-auth=false"];
    const event = {
        definition: {
            metadata: { labels: { "external-secrets.io/component": "webhook" }, annotations: { "x.io/tolerations": '[ {"key": "a"} ]' } },
            spec: { containers: [{ image, args }] },
            status: { containerStatuses: [{ image, imageID: image }], images: [{ names: [image] }] },
        },
    };
    assert.deepEqual(maskEvent(event), event);
});

test("masks secrets given in tool-specific or less common forms", () => {
    const S = "Zq9SECRETq";
    const containers = [
        { command: ["mysql"], args: ["-uroot", `-p${S}`] },
        { command: ["redis-cli", "-a", S, "ping"] },
        { args: ["sshpass", "-p", S, "ssh", "x"] },
        { args: ["curl", "-u", `bob:${S}`] },
        { args: ["curl", "--user", `bob:${S}`] },
        ...["ApiKey", "token", "Digest"].map((scheme) => ({ args: ["-H", `Authorization: ${scheme} ${S}`] })),
        ...[
            `--auth=${S}`, `--encryption-key=${S}`, `--client-key-data=${S}`, `Cookie: sid=${S}`, `bob:${S}@tcp(db:3306)/x`,
            `mysql -uroot -p${S}`, `redis-cli -h r -a ${S} ping`, `sshpass -p '${S}' ssh x`, `echo ${S} | docker login --password-stdin`,
            `SIGNING_KEY=${S} run`, `PASSWORD=$(echo ${S})`, `https://x/?a=1&sig=${S}`, `token => ${S}`,
            `https://discord.com/api/webhooks/1/${S}`, `curl -H "Authorization: token ${S}" http://x`,
        ].map((script) => ({ args: ["-c", script] })),
    ];
    for (const container of containers) {
        const out = JSON.stringify(maskEvent({ definition: { spec: { containers: [container] } } }));
        assert.ok(!out.includes(S), JSON.stringify(container));
    }
    const plain = { command: ["sh", "-c", "mkdir -p /data && ls -a /data"], args: ["-p", "8080", "--author=x", "--key-prefix=a"] };
    assert.deepEqual(maskEvent(plain), plain);
});
