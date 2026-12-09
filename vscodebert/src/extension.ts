import * as vscode from "vscode";

interface Finding {
  id: string;
  title: string;
  score: number | null; // CVSS; null with the pairs model, which does not predict it
  severity: "critical" | "high" | "medium" | "low" | "none" | "unknown";
  description: string;
  confidence: number;
  start_line: number;
  end_line: number;
  symbol?: string | null;
}

interface AnalyzeResponse {
  findings: Finding[];
  chunks_scanned: number;
}

let diagnostics: vscode.DiagnosticCollection;
let statusBar: vscode.StatusBarItem;
let output: vscode.OutputChannel;
const inflight = new Map<string, AbortController>();
const timers = new Map<string, ReturnType<typeof setTimeout>>();

function cfg() {
  return vscode.workspace.getConfiguration("vulnScanner");
}

function toSeverity(s: Finding["severity"]): vscode.DiagnosticSeverity {
  switch (s) {
    case "critical":
    case "high":
      return vscode.DiagnosticSeverity.Error;
    case "medium":
    case "unknown":
      return vscode.DiagnosticSeverity.Warning;
    default:
      return vscode.DiagnosticSeverity.Information;
  }
}

function toDiagnostic(doc: vscode.TextDocument, f: Finding): vscode.Diagnostic {
  const startLine = Math.min(f.start_line, doc.lineCount - 1);
  const endLine = Math.min(f.end_line, doc.lineCount - 1);
  // Underline the first line only (whole functions would be too noisy).
  const range = new vscode.Range(
    startLine,
    doc.lineAt(startLine).firstNonWhitespaceCharacterIndex,
    startLine,
    doc.lineAt(startLine).text.length
  );
  const where = f.symbol ? ` in ${f.symbol}()` : endLine > startLine ? ` (lines ${startLine + 1}-${endLine + 1})` : "";
  const d = new vscode.Diagnostic(
    range,
    `${f.title}${where}\n` +
      (f.score === null || f.score === undefined
        ? `Confidence ${(f.confidence * 100).toFixed(0)}%`
        : `Score ${f.score.toFixed(1)} (${f.severity})`) +
      `, \n${f.description}`,
    toSeverity(f.severity)
  );
  d.source = "ID";
  d.code = f.id;
  return d;
}

async function scan(doc: vscode.TextDocument, notify = false): Promise<void> {
  if (doc.languageId !== "python") {
    if (notify) {
		vscode.window.showInformationMessage("Vulnerability Scanner currently supports Python files.");
	}
		return;
  }
  const key = doc.uri.toString();
  inflight.get(key)?.abort(); // cancel the previous request for this file
  const ctrl = new AbortController();
  inflight.set(key, ctrl);

  const c = cfg();
  const headers: Record<string, string> = { "Content-Type": "application/json" };
  const apiKey = c.get<string>("apiKey");
  if (apiKey) {headers["X-API-Key"] = apiKey;}

  statusBar.text = "$(sync~spin) Scanning...";
  statusBar.show();
  try {
    const res = await fetch(`${c.get<string>("serverUrl")}/analyze`, {
      method: "POST",
      headers,
      signal: ctrl.signal,
      body: JSON.stringify({
        code: doc.getText(),
        language: doc.languageId,
        min_confidence: c.get<number>("minConfidence", 0.6),
      }),
    });
    if (!res.ok) {throw new Error(`Server returned ${res.status}: ${await res.text()}`);}
    const data = (await res.json()) as AnalyzeResponse;
    diagnostics.set(doc.uri, data.findings.map((f) => toDiagnostic(doc, f)));
    statusBar.text =
      data.findings.length === 0
        ? "$(shield) No findings"
        : `$(warning) ${data.findings.length} potential vulnerabilit${data.findings.length === 1 ? "y" : "ies"}`;
    output.appendLine(`[${new Date().toLocaleTimeString()}] ${doc.fileName}: ${data.findings.length} finding(s), ${data.chunks_scanned} chunk(s)`);
  } catch (err: any) {
    if (err?.name === "AbortError") {return;} // superseded by a newer scan
    statusBar.text = "$(error) Scanner offline";
    output.appendLine(`[error] ${err?.message ?? err}`);
    if (notify) {
      vscode.window.showErrorMessage(
        `Vulnerability Scanner: cannot reach ${c.get<string>("serverUrl")}. Is the FastAPI server running?`
      );
    }
  } finally {
    if (inflight.get(key) === ctrl) {inflight.delete(key);}
  }
}

export function activate(context: vscode.ExtensionContext) {
  diagnostics = vscode.languages.createDiagnosticCollection("codebert-vuln");
  output = vscode.window.createOutputChannel("Vulnerability Scanner");
  statusBar = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Left, 0);
  statusBar.command = "vulnScanner.scanFile";
  statusBar.text = "$(shield) Vuln Scanner";
  statusBar.show();

  context.subscriptions.push(
    diagnostics,
    output,
    statusBar,

    vscode.commands.registerCommand("vulnScanner.scanFile", () => {
      const ed = vscode.window.activeTextEditor;
      if (ed) {void scan(ed.document, true);}
    }),
    vscode.commands.registerCommand("vulnScanner.clear", () => diagnostics.clear()),

    vscode.workspace.onDidSaveTextDocument((doc) => {
      if (cfg().get<string>("scanOn") === "save") {void scan(doc);}
    }),

    vscode.workspace.onDidChangeTextDocument((e) => {
      if (cfg().get<string>("scanOn") !== "type") {return;}
      const key = e.document.uri.toString();
      clearTimeout(timers.get(key));
      timers.set(
        key,
        setTimeout(() => void scan(e.document), cfg().get<number>("debounceMs", 1500))
      );
    }),

    vscode.workspace.onDidCloseTextDocument((doc) => {
      diagnostics.delete(doc.uri);
      inflight.get(doc.uri.toString())?.abort();
    }),

    vscode.workspace.onDidOpenTextDocument((doc) => {
      if (cfg().get<string>("scanOn") !== "manual") {void scan(doc);}
    })
  );

  // Scan whatever is already open.
  if (vscode.window.activeTextEditor && cfg().get<string>("scanOn") !== "manual") {
    void scan(vscode.window.activeTextEditor.document);
  }
}

export function deactivate() {
  inflight.forEach((c) => c.abort());
  timers.forEach((t) => clearTimeout(t));
}