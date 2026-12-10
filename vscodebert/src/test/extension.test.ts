import * as assert from "assert";
import * as http from "http";
import { AddressInfo } from "net";
import * as vscode from "vscode";

// The tests run the real extension in VS Code against a fake FastAPI server,
// so they need neither the CodeBERT model nor Python.
const EXTENSION_ID = "local.codebert-vuln-scanner";

const PAIRS_FINDING = {
  id: "CODEBERT-PAIRS",
  title: "Possible vulnerability",
  score: null,
  severity: "unknown",
  description: "Looks like code before a fix.",
  confidence: 0.87,
  start_line: 2,
  end_line: 3,
  symbol: "read_file",
};
const CVE_FINDING = { ...PAIRS_FINDING, id: "CVE-2024-0001", score: 9.8, severity: "critical" };
const CODE = "import os\n\ndef read_file(name):\n    return open(os.path.join('/srv', name)).read()\n";

suite("CodeBERT Vulnerability Scanner", () => {
  let server: http.Server;
  let findings: unknown[] = [];
  let status = 200;
  let requests: { url?: string; body: any }[] = [];
  const cfg = () => vscode.workspace.getConfiguration("vulnScanner");
  const set = (key: string, value: unknown) => cfg().update(key, value, vscode.ConfigurationTarget.Global);

  const waitFor = async (what: string, ok: () => boolean) => {
    for (let i = 0; i < 100; i++) {
      if (ok()) { return; }
      await new Promise((r) => setTimeout(r, 50));
    }
    assert.fail(`Timed out waiting for: ${what}`);
  };
  const open = async (language: string, content = CODE) => {
    const doc = await vscode.workspace.openTextDocument({ language, content });
    await vscode.window.showTextDocument(doc);
    return doc;
  };
  const scan = () => vscode.commands.executeCommand("vulnScanner.scanFile");

  suiteSetup(async () => {
    server = http.createServer((req, res) => {
      let raw = "";
      req.on("data", (c) => (raw += c));
      req.on("end", () => {
        requests.push({ url: req.url, body: JSON.parse(raw) });
        res.writeHead(status, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ findings, chunks_scanned: 1 }));
      });
    });
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", () => r()));
    await set("serverUrl", `http://127.0.0.1:${(server.address() as AddressInfo).port}`);
    await set("scanOn", "manual");
    await vscode.extensions.getExtension(EXTENSION_ID)!.activate();
  });

  setup(() => {
    findings = [];
    status = 200;
    requests = [];
  });

  teardown(async () => {
    await vscode.commands.executeCommand("vulnScanner.clear");
    await vscode.commands.executeCommand("workbench.action.closeAllEditors");
  });

  suiteTeardown(async () => {
    await set("serverUrl", undefined);
    await set("scanOn", undefined);
    server.close();
  });

  test("registers its commands", async () => {
    const commands = await vscode.commands.getCommands(true);
    assert.ok(commands.includes("vulnScanner.scanFile"));
    assert.ok(commands.includes("vulnScanner.clear"));
  });

  test("sends the file to /analyze and shows a pairs-model finding", async () => {
    findings = [PAIRS_FINDING];
    const doc = await open("python");
    await scan();
    await waitFor("a diagnostic", () => vscode.languages.getDiagnostics(doc.uri).length === 1);

    assert.strictEqual(requests[0].url, "/analyze");
    assert.deepStrictEqual(requests[0].body, { code: CODE, language: "python", min_confidence: 0.6 });
    const [d] = vscode.languages.getDiagnostics(doc.uri);
    assert.strictEqual(d.range.start.line, 2);
    assert.strictEqual(d.severity, vscode.DiagnosticSeverity.Warning);
    assert.strictEqual(d.code, "CODEBERT-PAIRS");
    assert.match(d.message, /Confidence 87%/);
  });

  test("shows the CVSS score of a per-CVE finding", async () => {
    findings = [CVE_FINDING];
    const doc = await open("python");
    await scan();
    await waitFor("a diagnostic", () => vscode.languages.getDiagnostics(doc.uri).length === 1);

    const [d] = vscode.languages.getDiagnostics(doc.uri);
    assert.strictEqual(d.severity, vscode.DiagnosticSeverity.Error);
    assert.match(d.message, /Score 9\.8 \(critical\)/);
  });

  test("clears the findings", async () => {
    findings = [PAIRS_FINDING];
    const doc = await open("python");
    await scan();
    await waitFor("a diagnostic", () => vscode.languages.getDiagnostics(doc.uri).length === 1);
    await vscode.commands.executeCommand("vulnScanner.clear");
    await waitFor("no diagnostics", () => vscode.languages.getDiagnostics(doc.uri).length === 0);
  });

  test("does not send files that are not Python", async () => {
    await open("plaintext", "hello");
    await scan();
    await new Promise((r) => setTimeout(r, 300));
    assert.strictEqual(requests.length, 0);
  });

  test("shows no findings when the server fails", async () => {
    status = 500;
    findings = [PAIRS_FINDING];
    const doc = await open("python");
    await scan();
    await waitFor("the request", () => requests.length === 1);
    await new Promise((r) => setTimeout(r, 300));
    assert.strictEqual(vscode.languages.getDiagnostics(doc.uri).length, 0);
  });
});
