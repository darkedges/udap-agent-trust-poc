import React, { useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import "./style.css";
type Agent = {
  id: string;
  name: string;
  org: string;
  status: string;
  uri: string;
  requested: string[];
  policy: string[];
  client_id: string | null;
  reason: string;
  rotation_csr?: string;
  certificates: {
    pem: string;
    fingerprint: string;
    serial: string;
    expiry: number;
    revoked: boolean;
  }[];
};
type User = { name: string; role: string; org: string };
const scopes = ["documents.read", "recommendations.create"];
async function api(path: string, body?: unknown) {
  const csrf =
    document.cookie
      .split("; ")
      .find((x) => x.startsWith("csrf="))
      ?.split("=")[1] || "";
  const r = await fetch(path, {
    method: body === undefined ? "GET" : "POST",
    headers: { "Content-Type": "application/json", "X-CSRF": csrf },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const data = await r.json();
  if (!r.ok) throw new Error(JSON.stringify(data));
  return data;
}
function App() {
  const [config,setConfig]=useState({provider:"local",issuer:"",token_endpoint:"",certificate_only:true});
  const [auditQuery, setAuditQuery] = useState("");
  const [user, setUser] = useState<User | null>(null),
    [agents, setAgents] = useState<Agent[]>([]),
    [selected, setSelected] = useState(""),
    [error, setError] = useState(""),
    [busy, setBusy] = useState(false),
    [events, setEvents] = useState<unknown[]>([]),
    [result, setResult] = useState<unknown>(null),
    [handle, setHandle] = useState(""),
    [chosen, setChosen] = useState(scopes),
    [username, setUsername] = useState("partner-a"),
    [password, setPassword] = useState(""),
    [name, setName] = useState("Research agent"),
    [direct, setDirect] = useState(false),
    [tab, setTab] = useState("workspace");
  const agent = agents.find((a) => a.id === selected);
  async function refresh() {
    const [a, e, c] = await Promise.all([api("/api/agents"), api("/api/audit"),api("/api/config")]);
    setConfig(c);
    setAgents(a);
    setEvents(e);
  }
  async function run(fn: () => Promise<unknown>) {
    setBusy(true);
    setError("");
    try {
      setResult(await fn());
      await refresh();
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  }
  useEffect(() => {
    api("/api/me")
      .then((u) => {
        setUser(u);
        refresh().catch(() => {});
      })
      .catch(() => {});
  }, []);
  useEffect(() => {
    setHandle("");
    if (agent) setChosen(agent.policy.length ? agent.policy : agent.requested);
  }, [selected]);
  useEffect(() => {
    if (!user) return;
    const id = setInterval(() => refresh().catch(() => {}), 5000);
    return () => clearInterval(id);
  }, [user]);
  const action = (act: string, extra: object = {}) =>
    run(() =>
      api("/api/agents/" + selected + "/" + act, {
        scopes: chosen,
        reason: "POC administrator decision",
        ...extra,
      }),
    );
  const operate = (act: string) =>
    run(async () => {
      const r = await api("/agent/" + selected + "/" + act, {
        scope: chosen.join(" "),
        direct,
        token_handle: handle,
      });
      if (r.token_handle) setHandle(r.token_handle);
      return r;
    });
  const toggle = (s: string) =>
    setChosen(
      chosen.includes(s) ? chosen.filter((x) => x !== s) : [...chosen, s],
    );
  if (!user)
    return (
      <main className="login">
        <div className="eyebrow">AGENT TRUST / LOCAL POC</div>
        <h1>
          Trust starts
          <br />
          with identity.
        </h1>
        <p>
          Certificate-backed registration, authentication and authorisation.
          Real cryptography. Visible decisions.
        </p>
        <form
          onSubmit={(e) => {
            e.preventDefault();
            setBusy(true);
            api("/api/login", { username, password })
              .then((u) => {
                setUser(u);
                refresh();
              })
              .catch((e) => setError(String(e)))
              .finally(() => setBusy(false));
          }}
        >
          <h2>Enter your workspace</h2>
          <label>
            Account
            <select
              value={username}
              onChange={(e) => setUsername(e.target.value)}
            >
              <option>partner-a</option>
              <option>partner-b</option>
              <option>admin</option>
            </select>
          </label>
          <label>
            Password
            <input
              type="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              required
            />
          </label>
          <button disabled={busy}>Sign in</button>
          <p className="muted">Local demo password: DemoPass!2026</p>
        </form>
        <p role="alert">{error}</p>
      </main>
    );
  return (
    <>
      <header>
        <strong>◈ Agent Trust</strong>
        <span>
          {user.role === "admin" ? "Authority console" : "Operator workspace"}
        </span>
        <span className="identity">{user.name}</span>
        <button
          onClick={() =>
            api("/api/logout", {}).then(() => {
              setUser(null);
              setPassword("");
              setResult(null);
              setHandle("");
            })
          }
        >
          Sign out
        </button>
      </header>
      <main>
        <div className="eyebrow">
          CERTIFICATE-BACKED ACCESS / LIVE LOCAL ENVIRONMENT
        </div>
        <h1>
          {user.role === "admin"
            ? "Govern trust. Inspect every decision."
            : "Your agents. Their credentials. Their access."}
        </h1>
        <p className="muted">
          Enrollment approval activates an agent. Registration and
          certificate-only authentication are separate paths.
        </p>
        <nav>
          <button onClick={() => setTab("workspace")}>Workspace</button>
          <button onClick={() => setTab("audit")}>Audit trail</button>
          <button disabled={busy} onClick={() => run(refresh)}>
            Refresh
          </button>
        </nav>
        {error && (
          <div className="error" role="alert">
            {error}
          </div>
        )}
        {busy && <p role="status">Working…</p>}
        {user.role === "admin" && (
          <button
            disabled={busy}
            onClick={() => run(() => api("/agent/scenarios", {}))}
          >
            Run isolated lifecycle scenarios
          </button>
        )}
        {tab === "audit" ? (
          <section>
            <h2>Decision history</h2>
            <label>
              Search audit history
              <input
                value={auditQuery}
                onChange={(e) => setAuditQuery(e.target.value)}
              />
            </label>
            <button
              onClick={() => {
                const url = URL.createObjectURL(
                  new Blob(
                    [
                      JSON.stringify(
                        events.filter((e) =>
                          JSON.stringify(e)
                            .toLowerCase()
                            .includes(auditQuery.toLowerCase()),
                        ),
                        null,
                        2,
                      ),
                    ],
                    { type: "application/json" },
                  ),
                );
                const link = document.createElement("a");
                link.href = url;
                link.download = "audit.json";
                link.click();
                URL.revokeObjectURL(url);
              }}
            >
              Export audit JSON
            </button>
            <p>
              Newest decisions first. Sensitive assertions and tokens are
              excluded.
            </p>
            <pre>
              {JSON.stringify(
                events.filter((e) =>
                  JSON.stringify(e)
                    .toLowerCase()
                    .includes(auditQuery.toLowerCase()),
                ),
                null,
                2,
              )}
            </pre>
          </section>
        ) : (
          <div className="layout">
            <aside>
              <h2>
                Agents <small>{agents.length}</small>
              </h2>
              {agents.length === 0 && (
                <p>No agents yet. Submit an enrollment to begin.</p>
              )}
              {agents.map((a) => (
                <button
                  className={"agent " + (a.id === selected ? "selected" : "")}
                  key={a.id}
                  onClick={() => setSelected(a.id)}
                >
                  <strong>{a.name}</strong>
                  <span>
                    {a.org} · {a.status}
                  </span>
                </button>
              ))}
              {user.role === "operator" && (
                <form
                  onSubmit={(e) => {
                    e.preventDefault();
                    run(async () => {
                      const r = await api("/agent/create", {
                        name,
                        scope: scopes.join(" "),
                      });
                      setSelected(r.id);
                      return r;
                    });
                  }}
                >
                  <h3>Enroll a new agent</h3>
                  <label>
                    Name
                    <input
                      value={name}
                      onChange={(e) => setName(e.target.value)}
                      required
                    />
                  </label>
                  <button disabled={busy}>Generate key & submit</button>
                </form>
              )}
            </aside>
            <article>
              {!agent ? (
                <section>
                  <h2>Choose an agent to begin</h2>
                  <p>
                    Follow the lifecycle across both workspaces. Open a separate
                    browser profile to keep operator and administrator sessions
                    independent.
                  </p>
                  <ol>
                    <li>Operator submits a signed CSR.</li>
                    <li>Admin reviews identity and scope ceiling.</li>
                    <li>Operator registers or authenticates directly.</li>
                    <li>Exercise a protected operation, then change policy.</li>
                  </ol>
                </section>
              ) : (
                <>
                  <section>
                    <div className="eyebrow">
                      {agent.org} / {agent.status}
                    </div>
                    <h2>{agent.name}</h2>
                    <code>{agent.uri}</code>
                    <div className="metrics">
                      <div>
                        <small>Identity status</small>
                        <strong>{agent.status}</strong>
                      </div>
                      <div>
                        <small>Registration</small>
                        <strong>
                          {agent.client_id ? "Registered" : "Not registered"}
                        </strong>
                      </div>
                      <div>
                        <small>Certificates</small>
                        <strong>{agent.certificates.length}</strong>
                      </div>
                    </div>
                    <p>{agent.reason}</p>
                  </section>
                  <section>
                    <h2>Permissions & lifecycle</h2>
                    <p>
                      Requested ceiling: {agent.requested.join(", ")}
                      <br />
                      Live policy: {agent.policy.join(", ") || "None"}
                    </p>
                    {scopes.map((s) => (
                      <label className="check" key={s}>
                        <input
                          type="checkbox"
                          checked={chosen.includes(s)}
                          onChange={() => toggle(s)}
                        />
                        {s}
                      </label>
                    ))}
                    <div className="actions">
                      {user.role === "admin" ? (
                        <>
                          <button
                            disabled={busy || agent.status !== "pending"}
                            onClick={() => action("approve")}
                          >
                            Approve & issue certificate
                          </button>
                          <button
                            disabled={busy || agent.status !== "pending"}
                            onClick={() => action("reject")}
                          >
                            Reject enrollment
                          </button>
                          <button
                            disabled={busy}
                            onClick={() => action("policy")}
                          >
                            Apply live policy
                          </button>
                          <button
                            disabled={busy || agent.status !== "active"}
                            onClick={() => action("suspend")}
                          >
                            Suspend
                          </button>
                          <button
                            disabled={busy || agent.status !== "suspended"}
                            onClick={() => action("reactivate")}
                          >
                            Reactivate
                          </button>
                          {agent.rotation_csr && (
                            <button
                              disabled={busy}
                              onClick={() => action("approve-rotation")}
                            >
                              Approve rotation
                            </button>
                          )}
                        </>
                      ) : (
                        <button
                          disabled={busy || agent.status !== "active"}
                          onClick={() => operate("rotate")}
                        >
                          Request certificate rotation
                        </button>
                      )}
                    </div>
                  </section>
                  {user.role === "operator" && (
                    <section>
                      <h2>Authenticate & exercise access</h2>
                      <label>
                        Authentication path ({config.provider})
                        <select
                          value={direct ? "direct" : "registered"}
                          onChange={(e) => {
                            setDirect(e.target.value === "direct");
                            setHandle("");
                          }}
                        >
                          <option value="registered">
                            Dynamic registration + private_key_jwt
                          </option>
                          <option value="direct" disabled={!config.certificate_only}>
                            Certificate-only / unregistered (local provider only)
                          </option>
                        </select>
                      </label>
                      <div className="actions">
                        <button
                          disabled={busy || direct}
                          onClick={() => operate("register")}
                        >
                          Register client
                        </button>
                        <button
                          disabled={busy}
                          onClick={() => operate("token")}
                        >
                          Request token
                        </button>
                        <button
                          disabled={busy || !handle}
                          onClick={() => operate("documents")}
                        >
                          Read documents
                        </button>
                        <button
                          disabled={busy || !handle}
                          onClick={() => operate("recommendations")}
                        >
                          Create recommendation
                        </button>
                        <button
                          disabled={busy || !handle}
                          onClick={() => operate("reveal")}
                        >
                          Reveal bearer token
                        </button>
                      </div>
                      <p className="muted">
                        Tokens expire after 60 seconds. Existing tokens are
                        checked against current status, certificate and policy
                        on every resource request.
                      </p>
                    </section>
                  )}
                  <section>
                    <h2>Certificate inspector</h2>
                    {agent.certificates.length === 0 && (
                      <p>Awaiting approval and certificate issuance.</p>
                    )}
                    {agent.certificates.map((c) => (
                      <details key={c.fingerprint}>
                        <summary>
                          {c.revoked ? "Revoked" : "Issued"} · expires{" "}
                          {new Date(c.expiry * 1000).toLocaleString()}
                        </summary>
                        <p>SHA-256 fingerprint</p>
                        <code>{c.fingerprint}</code>
                        <p>Serial: {c.serial}</p>
                        <pre>{c.pem}</pre>
                        {user.role === "admin" && (
                          <button
                            disabled={busy || c.revoked}
                            onClick={() =>
                              action("revoke", { fingerprint: c.fingerprint })
                            }
                          >
                            Revoke certificate
                          </button>
                        )}
                      </details>
                    ))}
                  </section>
                </>
              )}
              {result !== null && (
                <section aria-live="polite">
                  <h2>Latest exchange</h2><p>Provider: {config.provider}<br/>Issuer: {config.issuer}<br/>Token endpoint: {config.token_endpoint}</p>
                  <pre>{JSON.stringify(result, null, 2)}</pre>
                  <button onClick={() => setResult(null)}>
                    Clear inspection
                  </button>
                </section>
              )}
            </article>
          </div>
        )}
      </main>
      <footer>
        Local trust-community POC · Synthetic resources · Not a UDAP conformance
        claim
      </footer>
    </>
  );
}
createRoot(document.getElementById("root")!).render(<App />);
