"use strict";
var __createBinding = (this && this.__createBinding) || (Object.create ? (function(o, m, k, k2) {
    if (k2 === undefined) k2 = k;
    var desc = Object.getOwnPropertyDescriptor(m, k);
    if (!desc || ("get" in desc ? !m.__esModule : desc.writable || desc.configurable)) {
      desc = { enumerable: true, get: function() { return m[k]; } };
    }
    Object.defineProperty(o, k2, desc);
}) : (function(o, m, k, k2) {
    if (k2 === undefined) k2 = k;
    o[k2] = m[k];
}));
var __setModuleDefault = (this && this.__setModuleDefault) || (Object.create ? (function(o, v) {
    Object.defineProperty(o, "default", { enumerable: true, value: v });
}) : function(o, v) {
    o["default"] = v;
});
var __importStar = (this && this.__importStar) || (function () {
    var ownKeys = function(o) {
        ownKeys = Object.getOwnPropertyNames || function (o) {
            var ar = [];
            for (var k in o) if (Object.prototype.hasOwnProperty.call(o, k)) ar[ar.length] = k;
            return ar;
        };
        return ownKeys(o);
    };
    return function (mod) {
        if (mod && mod.__esModule) return mod;
        var result = {};
        if (mod != null) for (var k = ownKeys(mod), i = 0; i < k.length; i++) if (k[i] !== "default") __createBinding(result, mod, k[i]);
        __setModuleDefault(result, mod);
        return result;
    };
})();
Object.defineProperty(exports, "__esModule", { value: true });
exports.activate = activate;
exports.deactivate = deactivate;
const vscode = __importStar(require("vscode"));
let diagnostics;
let statusBar;
let output;
const inflight = new Map();
const timers = new Map();
function cfg() {
    return vscode.workspace.getConfiguration("vulnScanner");
}
function toSeverity(s) {
    switch (s) {
        case "critical":
        case "high":
            return vscode.DiagnosticSeverity.Error;
        case "medium":
            return vscode.DiagnosticSeverity.Warning;
        default:
            return vscode.DiagnosticSeverity.Information;
    }
}
function toDiagnostic(doc, f) {
    const startLine = Math.min(f.start_line, doc.lineCount - 1);
    const endLine = Math.min(f.end_line, doc.lineCount - 1);
    // Underline the first line only (whole functions would be too noisy).
    const range = new vscode.Range(startLine, doc.lineAt(startLine).firstNonWhitespaceCharacterIndex, startLine, doc.lineAt(startLine).text.length);
    const where = f.symbol ? ` in ${f.symbol}()` : endLine > startLine ? ` (lines ${startLine + 1}-${endLine + 1})` : "";
    const d = new vscode.Diagnostic(range, `${f.title}${where}\nScore ${f.score.toFixed(1)} (${f.severity}), \n${f.description}`, toSeverity(f.severity));
    d.source = "ID";
    d.code = f.id;
    return d;
}
async function scan(doc, notify = false) {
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
    const headers = { "Content-Type": "application/json" };
    const apiKey = c.get("apiKey");
    if (apiKey) {
        headers["X-API-Key"] = apiKey;
    }
    statusBar.text = "$(sync~spin) Scanning...";
    statusBar.show();
    try {
        const res = await fetch(`${c.get("serverUrl")}/analyze`, {
            method: "POST",
            headers,
            signal: ctrl.signal,
            body: JSON.stringify({
                code: doc.getText(),
                language: doc.languageId,
                min_confidence: c.get("minConfidence", 0.6),
            }),
        });
        if (!res.ok) {
            throw new Error(`Server returned ${res.status}: ${await res.text()}`);
        }
        const data = (await res.json());
        diagnostics.set(doc.uri, data.findings.map((f) => toDiagnostic(doc, f)));
        statusBar.text =
            data.findings.length === 0
                ? "$(shield) No findings"
                : `$(warning) ${data.findings.length} potential vulnerabilit${data.findings.length === 1 ? "y" : "ies"}`;
        output.appendLine(`[${new Date().toLocaleTimeString()}] ${doc.fileName}: ${data.findings.length} finding(s), ${data.chunks_scanned} chunk(s)`);
    }
    catch (err) {
        if (err?.name === "AbortError") {
            return;
        } // superseded by a newer scan
        statusBar.text = "$(error) Scanner offline";
        output.appendLine(`[error] ${err?.message ?? err}`);
        if (notify) {
            vscode.window.showErrorMessage(`Vulnerability Scanner: cannot reach ${c.get("serverUrl")}. Is the FastAPI server running?`);
        }
    }
    finally {
        if (inflight.get(key) === ctrl) {
            inflight.delete(key);
        }
    }
}
function activate(context) {
    diagnostics = vscode.languages.createDiagnosticCollection("codebert-vuln");
    output = vscode.window.createOutputChannel("Vulnerability Scanner");
    statusBar = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Left, 0);
    statusBar.command = "vulnScanner.scanFile";
    statusBar.text = "$(shield) Vuln Scanner";
    statusBar.show();
    context.subscriptions.push(diagnostics, output, statusBar, vscode.commands.registerCommand("vulnScanner.scanFile", () => {
        const ed = vscode.window.activeTextEditor;
        if (ed) {
            void scan(ed.document, true);
        }
    }), vscode.commands.registerCommand("vulnScanner.clear", () => diagnostics.clear()), vscode.workspace.onDidSaveTextDocument((doc) => {
        if (cfg().get("scanOn") === "save") {
            void scan(doc);
        }
    }), vscode.workspace.onDidChangeTextDocument((e) => {
        if (cfg().get("scanOn") !== "type") {
            return;
        }
        const key = e.document.uri.toString();
        clearTimeout(timers.get(key));
        timers.set(key, setTimeout(() => void scan(e.document), cfg().get("debounceMs", 1500)));
    }), vscode.workspace.onDidCloseTextDocument((doc) => {
        diagnostics.delete(doc.uri);
        inflight.get(doc.uri.toString())?.abort();
    }), vscode.workspace.onDidOpenTextDocument((doc) => {
        if (cfg().get("scanOn") !== "manual") {
            void scan(doc);
        }
    }));
    // Scan whatever is already open.
    if (vscode.window.activeTextEditor && cfg().get("scanOn") !== "manual") {
        void scan(vscode.window.activeTextEditor.document);
    }
}
function deactivate() {
    inflight.forEach((c) => c.abort());
    timers.forEach((t) => clearTimeout(t));
}
//# sourceMappingURL=extension.js.map