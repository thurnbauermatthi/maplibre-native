import { execFileSync } from "node:child_process";
import { appendFileSync } from "node:fs";

// Queries OSV (https://osv.dev) for advisories affecting the commit each git submodule is pinned to.
// The commits are read from the git index, so the submodules do not need to be checked out.

const OSV_API = "https://api.osv.dev/v1";

// Submodules that are not compiled into the Node binary (@maplibre/maplibre-gl-native with the OpenGL renderer).
// Their findings are reported as warnings. Findings in all other submodules fail the scan, so new submodules
// are treated as part of the binary until they are listed here.
const NOT_IN_NODE_BINARY = new Map<string, string>([
  ["docs/doxygen/doxygen-awesome-css", "documentation"],
  ["platform/windows/vendor/vcpkg", "Windows package manager, its ports are not covered by this scan"],
  ["vendor/args", "command line tools"],
  ["vendor/benchmark", "benchmarks"],
  ["vendor/cpp-httplib", "tests"],
  ["vendor/googletest", "tests"],
  ["vendor/maplibre-native-base/deps/pixelmatch-cpp", "tests"],
  ["vendor/maplibre-native-base/deps/jni.hpp", "Android"],
  ["vendor/metal-cpp", "Apple platforms"],
  ["vendor/zip-archive", "Apple platforms"],
  ["vendor/glslang", "Vulkan renderer"],
  ["vendor/Vulkan-Headers", "Vulkan renderer"],
  ["vendor/VulkanMemoryAllocator", "Vulkan renderer"],
  ["vendor/webgpu-cpp", "WebGPU renderer"],
  ["vendor/wgpu-native", "WebGPU renderer"],
]);

type Submodule = { path: string; commit: string };

type OsvBatchResponse = { results: { vulns?: { id: string }[] }[] };

type OsvVulnerability = { id: string; summary?: string; details?: string };

type Finding = { submodule: Submodule; vulnerabilities: OsvVulnerability[]; excludedReason?: string };

function getSubmodules(): Submodule[] {
  const index = execFileSync("git", ["ls-files", "--stage", "-z"], { encoding: "utf8", maxBuffer: 64 * 1024 * 1024 });
  return index
    .split("\0")
    .filter((entry) => entry.startsWith("160000 "))
    .map((entry) => {
      const [metadata, path] = entry.split("\t");
      return { path, commit: metadata.split(" ")[1] };
    });
}

async function fetchJson<T>(url: string, init?: RequestInit): Promise<T> {
  const response = await fetch(url, init);
  if (!response.ok) {
    throw new Error(`${init?.method ?? "GET"} ${url} failed with ${response.status} ${response.statusText}`);
  }
  return (await response.json()) as T;
}

async function queryVulnerabilityIds(submodules: Submodule[]): Promise<string[][]> {
  const response = await fetchJson<OsvBatchResponse>(`${OSV_API}/querybatch`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ queries: submodules.map(({ commit }) => ({ commit })) }),
  });
  return response.results.map((result) => (result.vulns ?? []).map(({ id }) => id));
}

async function getVulnerabilityDetails(ids: string[]): Promise<Map<string, OsvVulnerability>> {
  const details = await Promise.all(ids.map((id) => fetchJson<OsvVulnerability>(`${OSV_API}/vulns/${id}`)));
  return new Map(details.map((vulnerability) => [vulnerability.id, vulnerability]));
}

function escapeWorkflowCommand(value: string): string {
  return value.replaceAll("%", "%25").replaceAll("\r", "%0D").replaceAll("\n", "%0A");
}

function getSummary(vulnerability: OsvVulnerability): string | undefined {
  const summary = vulnerability.summary ?? vulnerability.details?.trim().split("\n")[0];
  return summary && summary.length > 200 ? `${summary.slice(0, 197)}...` : summary;
}

function describe(vulnerability: OsvVulnerability): string {
  const summary = getSummary(vulnerability);
  return summary ? `${vulnerability.id}: ${summary}` : vulnerability.id;
}

function toMarkdown(findings: Finding[], submoduleCount: number): string {
  const lines = [`## Submodule vulnerability scan`, "", `Checked ${submoduleCount} submodules against OSV.`, ""];
  if (findings.length === 0) {
    lines.push("No known vulnerabilities found.");
  }
  for (const { submodule, vulnerabilities, excludedReason } of findings) {
    const scope = excludedReason ? `not in the Node binary (${excludedReason})` : "**in the Node binary**";
    lines.push(`### ${submodule.path} @ ${submodule.commit.slice(0, 8)}, ${scope}`, "");
    for (const vulnerability of vulnerabilities) {
      const link = `[${vulnerability.id}](https://osv.dev/vulnerability/${vulnerability.id})`;
      const summary = getSummary(vulnerability);
      lines.push(`- ${link}${summary ? `: ${summary}` : ""}`);
    }
    lines.push("");
  }
  return lines.join("\n");
}

async function run(): Promise<boolean> {
  const submodules = getSubmodules();
  const idsPerSubmodule = await queryVulnerabilityIds(submodules);
  const details = await getVulnerabilityDetails([...new Set(idsPerSubmodule.flat())].sort());

  const findings: Finding[] = submodules
    .map((submodule, index) => ({
      submodule,
      vulnerabilities: idsPerSubmodule[index].map((id) => details.get(id) ?? { id }),
      excludedReason: NOT_IN_NODE_BINARY.get(submodule.path),
    }))
    .filter(({ vulnerabilities }) => vulnerabilities.length > 0)
    .sort((a, b) => Number(a.excludedReason !== undefined) - Number(b.excludedReason !== undefined));

  for (const { submodule, vulnerabilities, excludedReason } of findings) {
    const command = excludedReason ? "warning" : "error";
    const title = `${submodule.path}: ${vulnerabilities.length} known vulnerabilities`;
    const message = vulnerabilities.map(describe).join("\n");
    console.log(`::${command} title=${escapeWorkflowCommand(title)}::${escapeWorkflowCommand(message)}`);
  }

  const markdown = toMarkdown(findings, submodules.length);
  if (process.env.GITHUB_STEP_SUMMARY) {
    appendFileSync(process.env.GITHUB_STEP_SUMMARY, `${markdown}\n`);
  } else {
    console.log(markdown);
  }

  return findings.every(({ excludedReason }) => excludedReason !== undefined);
}

try {
  if (!(await run())) {
    process.exitCode = 1;
  }
} catch (err) {
  console.log(`::error::${escapeWorkflowCommand(err instanceof Error ? err.message : `${err}`)}`);
  process.exitCode = 1;
}
