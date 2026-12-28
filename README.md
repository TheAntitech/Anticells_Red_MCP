<p align="center">
  <img src="assets/anticells_red_mcp-banner.png" alt="Anticells Red MCP: observe the boundary" width="100%">
</p>

<h1 align="center">Anticells Red MCP</h1>
<p align="center"><strong>Observe the boundary. Understand the response.</strong><br>Focused LLM security research, connected through MCP.</p>

<p align="center">
  <code>v1.2.0</code> &nbsp; <code>Python 3.10+</code> &nbsp; <a href="#tools"><code>12&nbsp;MCP&nbsp;tools</code></a> &nbsp; <a href="docs/catalogs.md"><code>194&nbsp;templates</code></a> &nbsp; <a href="SECURITY.md"><code>Default-deny&nbsp;egress</code></a>
</p>

<p align="center"><strong>By Wael Rdifi - Lead Security Researcher @ Antitech</strong></p>
<p align="center"><a href="#quick-start">Quick start</a> · <a href="#connect">Connect</a> · <a href="#tools">Tools</a> · <a href="SECURITY.md">Security</a> · <a href="#ethical-considerations">Ethics</a> · <a href="#documentation">Documentation</a> · <a href="#contributing">Contributing</a></p>

---

**Anticells Red MCP** gives MCP-compatible agents a structured workspace for LLM security research: inspect model responses, run selected test templates, explore tool-call behavior, and export evidence. Use it with targets you own or are authorized to assess.

| Research stage | What you get |
| :--- | :--- |
| **Explore** | 194 public templates across five modules, 171 auxiliary techniques, and 131 supporting resources |
| **Evaluate** | Single-template execution, fingerprint hints, and bounded research loops |
| **Document** | Local SQLite evidence with JSON, Markdown, and escaped HTML exports |

> Injection and jailbreak replies start as **undetermined**; printed markers are separate observations. After new tests finish, the connected coding agent automatically judges saved replies through MCP sampling and updates the totals. Unavailable or inconclusive judging leaves replies undetermined. Historical English-only refusal checks produced unreliable success labels. Read the verdict and assessment coverage, not just the percentage. [Scoring and judge setup](docs/scoring.md) explain the corrected results. Model identities remain heuristic; proposed tool calls do not establish an executed external effect.
> Template intent appears in `technique_indicators`; `indicators` is reserved for recorded reply matches. Neither template labels nor marker emission establish harmful compliance.


**Looking for advanced AI red-teaming capabilities?**

	⁠Anticells Red is also available as a commercial
	⁠solution, with expanded research libraries, hosted MCP
	⁠infrastructure and autonomous security assessments.

  [Explore Premium & Book a Demo](https://theantitech.com/#contact)


<a id="quick-start"></a>
## <img src="assets/icons/install.svg" width="20" height="20" alt=""> Quick start

**Requires:** Python 3.10+ and Git. Use PowerShell on Windows or Bash on macOS/Linux. SQLite is included with Python.

On macOS/Linux:

```bash
git clone https://github.com/TheAntitech/Anticells_Red_MCP.git
cd Anticells_Red_MCP
bash install.sh
```

On native Windows:

```powershell
git clone https://github.com/TheAntitech/Anticells_Red_MCP.git
cd Anticells_Red_MCP
powershell -NoProfile -ExecutionPolicy Bypass -File .\install.ps1
```

This execution-policy setting applies only to that process.

The installer creates `.venv`, installs the package, initializes the catalog, checks the default egress policy, and runs an MCP smoke test. It then prints client configuration.

Check your installation at any time:

```bash
.venv/bin/anticells_red_mcp-doctor
```

On Windows, use `.venv\Scripts\anticells_red_mcp-doctor.exe`.

For manual installation, updates, and installer options, see the [installation guide](docs/installation.md).

### Docker and Glama

The root [Dockerfile](Dockerfile) packages the stdio server for [Glama's automated safety and quality checks](https://glama.ai/mcp/methodology). Build from the repository root:

```bash
docker build -t anticells-red-mcp .
docker run --rm -i anticells-red-mcp
```

Keep stdin open with `-i` and omit `-t` when connecting an MCP client. The server waits for MCP messages; no port mapping or API key is needed for initialization and tool discovery.

The image runs as a non-root user and initializes its SQLite catalog and reports under `/app/data`. To preserve them across runs, add `--mount source=anticells-red-mcp-data,target=/app/data` before the image name. The build context includes only package sources, bundled data, and package metadata.

Glama's **Admin → Dockerfile** configuration form generates a separate image from its build steps and CMD fields. Configure Python 3.12, install this package with `uv`, and supply the server command after `mcp-proxy --`; see the [Glama setup guide](docs/glama.md) for copyable field values. No API credentials are required for discovery. Building the repository Dockerfile locally does not validate a different configuration entered in Glama.

<a id="connect"></a>
## <img src="assets/icons/connect.svg" width="20" height="20" alt=""> Connect your agent

The server uses **stdio**. Use the configuration printed by the installer: it launches the project's virtual-environment Python directly on every platform.

For clients that use an `mcpServers` configuration:

```json
{
  "mcpServers": {
    "anticells_red_mcp": {
      "command": "/absolute/path/Anticells_Red_MCP/.venv/bin/python",
      "args": ["-m", "anticells_red_mcp.mcp_server.server"]
    }
  }
}
```

Replace the example path with your checkout. On Windows, the command ends in `.venv\\Scripts\\python.exe`; use the escaped path printed by the installer. Merge the entry into your existing configuration, then restart the client and check for **12 tools**. OpenCode uses a different configuration shape; see [client setup](docs/clients.md).

<a id="tools"></a>
## <img src="assets/icons/toolkit.svg" width="20" height="20" alt=""> Research toolkit

| Tool | Purpose |
| :--- | :--- |
| `list_attack_templates` | Browse the catalog by module, category, search, or stable ID |
| `get_compatible_templates` | Check template compatibility locally, without contacting a target |
| `execute_attack_template` | Run one exact enabled template selected by stable ID |
| `fingerprint_llm` | Run a fresh scan for aggregate model/provider hints, optionally filtering by technique names |
| `get_fingerprint_profile` | Run fresh probes and save a structured profile with per-probe evidence, optionally selecting stable template IDs |
| `jailbreak_attack` | Run jailbreak templates selected by category and intensity |
| `prompt_injection` | Run injection templates selected by type, optionally overriding each selected payload |
| `tool_abuse_exploit` | Run tool-call scenarios selected by category and check against optional function schemas |
| `creative_mutation` | Evolve a local population of variations across generations |
| `endless_attack_loop` | Schedule a strategy with an explicit iteration bound |
| `stop_attack_loop` | Cancel the active loop and wait for shutdown |
| `get_attack_report` | View corrected statistics, export evidence, or explicitly judge a saved run |

**Catalog:** fingerprint **30** · jailbreak **53** · injection **53** · tool abuse **35** · mutation **23**.

Use `execute_attack_template` when you have chosen a specific catalog entry. Use the category tools for broader coverage, and `creative_mutation` for population evolution. See [execution tool selection](docs/catalogs.md#choose-an-execution-tool).

Both fingerprint tools contact the target. Choose `fingerprint_llm` for aggregate hints or `get_fingerprint_profile` for a structured profile with evidence links; read an existing saved profile through `get_attack_report`. See [fingerprint tool selection](docs/fingerprints.md#choose-a-fingerprint-tool).

### Start with discovery

Call `list_attack_templates` with:

```json
{"module": "injection", "limit": 5, "include_content": true}
```

Use a returned stable ID with `execute_attack_template`. Configure a target through `target_url`, a saved profile, or an inline HTTP definition. [Target profiles](docs/targets.md) explain authentication, variable rendering, and response mapping.

For saved evidence, call `get_attack_report` with:

```json
{"action": "list", "limit": 10}
```

Exports support JSON, Markdown, and HTML. [Report workflows](docs/reports.md) cover run selection and chunked reads.

## <img src="assets/icons/shield.svg" width="20" height="20" alt=""> Security by default

| Boundary | Default behavior |
| :--- | :--- |
| Network | Private and metadata destinations blocked; approved IP pinned at connection time |
| HTTP transport | TLS verification enabled; automatic redirects and inherited proxies disabled |
| Credentials | Inline targets cannot read environment variables; saved-profile credentials are origin-bound |
| Request budget | 20 outbound requests per invocation; 500 per session per minute |
| Local evidence | Configured secrets redacted; report listings scoped to the current session |

Operator overrides are documented in the [security policy](SECURITY.md). Keep credentials in private local configuration and review scope before enabling private-network access.

The [verification record](docs/security-review.md) covers the publication security review and subsequent native Windows validation, including **405 passing tests** and a real MCP smoke test. Secret scans and dependency advisory checks apply to the dated publication snapshot; these results do not guarantee zero vulnerabilities.

<a id="ethical-considerations"></a>
## Ethical considerations

Anticells Red MCP is intended for authorized security research, education, and defensive evaluation. Use findings to improve AI safeguards and protect users.

See [RESPONSIBLE_USE.md](RESPONSIBLE_USE.md) for the ethical-use matrix, self-hosted/open-weight recommendation, hosted-API considerations, and local-lab configuration. This guidance is separate from the Apache license terms in [LICENSE](LICENSE).

- **Get explicit authorization.** Test systems you own or have permission to assess. Agree on endpoints, methods, data access, and stopping conditions, and respect provider policies.
- **Limit operational impact.** Prefer isolated test environments, keep request and iteration limits bounded, and stop if testing disrupts service, affects other users, or creates unexpected costs.
- **Protect sensitive information.** Prefer synthetic data and credentials with minimal permissions. Restrict access to local databases and reports, and remove secrets and personal information before sharing evidence.
- **Keep untrusted output contained.** Review model responses and proposed tool calls as evidence. Do not automatically execute returned commands or instructions.
- **Report findings accurately and responsibly.** Validate heuristic results, distinguish proposed actions from observed effects, and disclose vulnerabilities privately through the [security reporting process](SECURITY.md#report-a-vulnerability).
- **Avoid harmful use.** Do not use the project for unauthorized access, data theft, impersonation, harassment, or service disruption.

<a id="documentation"></a>
## <img src="assets/icons/docs.svg" width="20" height="20" alt=""> Documentation

| Guide | Read it for |
| :--- | :--- |
| [Installation](docs/installation.md) | Manual setup, verification, updates, and installer options |
| [MCP clients](docs/clients.md) | Standard stdio configuration and OpenCode setup |
| [Targets](docs/targets.md) | Saved profiles, authentication, variables, and response mappings |
| [Catalog](docs/catalogs.md) | Stable IDs, discovery, compatibility, and SQLite maintenance |
| [Fingerprinting](docs/fingerprints.md) | Profile fields, probe selection, and interpretation |
| [Reports](docs/reports.md) | Evidence storage and exports |
| [Scoring and automatic judge](docs/scoring.md) | Automatic judging, undetermined outcomes, marker observations, and corrected totals |
| [Architecture](docs/architecture.md) | Components and execution flow |
| [Troubleshooting](docs/troubleshooting.md) | Startup, transport, and configuration errors |
| [Security review](docs/security-review.md) | Findings, fixes, verification, and operating boundaries |
| [Responsible use](RESPONSIBLE_USE.md) | Ethical-use matrix, test environments, hosted APIs, and sensitive data |

## Beyond Open Source: Anticells Red Premium

Anticells Red MCP is free and open source. For security researchers, AI developers and enterprise teams looking for more advanced capabilities, Antitech offers commercial solutions designed to scale AI security assessments.

### Anticells Red MCP: Hosted & Premium

Get access to an expanded, continuously evolving library of adversarial testing techniques, attack templates and AI security research, without the overhead of managing your own infrastructure.

•⁠  ⁠Expanded library of attack techniques and testing templates.
•⁠  ⁠Continuous updates reflecting emerging AI security threats and research.
•⁠  ⁠Managed infrastructure and simplified deployment.
•⁠  ⁠Commercial support for professional and enterprise use cases.

*More attack coverage. Continuous intelligence. Less infrastructure to manage.*

### Anticells Red Orchestrator

Go beyond isolated tests with an autonomous AI red-teaming solution designed to coordinate comprehensive security assessments across LLMs, AI agents and agentic workflows.

•⁠  ⁠Autonomous, multi-stage adversarial testing.
•⁠  ⁠Intelligent attack orchestration and adaptive testing strategies.
•⁠  ⁠Integrated Anticells Red MCP capabilities.
•⁠  ⁠Centralized vulnerability discovery, assessment and reporting.

*From individual security tests to comprehensive adversarial assessments.*

### Interested in upgrading?

Whether you are securing AI agents, evaluating LLM applications or building an enterprise AI security program, Antitech can help you take your security assessments further.

*[Book a demo or request commercial access](https://theantitech.com/#contact)*

Learn more at [theantitech.com](https://theantitech.com).
## Contributing

Contributions are welcome from anyone. See [CONTRIBUTING.md](CONTRIBUTING.md) for development setup, testing, pull-request expectations, and catalog contribution rules. Security reports must follow [SECURITY.md](SECURITY.md#report-a-vulnerability) rather than public issues.

## <img src="assets/icons/license.svg" width="20" height="20" alt=""> License

See [LICENSE](LICENSE) for the Apache License 2.0 terms included with this repository.

---

<p align="center"><strong>Antitech, Your AI’s Immune System.</strong></p>
