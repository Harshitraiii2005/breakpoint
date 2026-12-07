"""Holdout 3: pick 8 repos no breakpoint version has scanned, before the 1.0.7 coverage round (PROTOCOL.md).

usage: python3 benchmark/holdout3_select.py   ->  benchmark/holdout3_repos.json

Web strand: holdout 2's candidates minus its 4 picks, checked again with holdout 2's rule.
Infra strand: the lists below, written before any candidate was checked. Nothing here scans code.
"""
import json
import random
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

from holdout2_select import gh, check

B = Path(__file__).resolve().parent
INFRA = {
    "ML": ["ultralytics/yolov5", "facebookresearch/detectron2", "Lightning-AI/litgpt", "hiyouga/LLaMA-Factory",
           "haotian-liu/LLaVA", "mlfoundations/open_clip", "facebookresearch/dinov2", "Stability-AI/generative-models"],
    "Terraform": ["terraform-aws-modules/terraform-aws-vpc", "terraform-aws-modules/terraform-aws-eks",
                  "aws-ia/terraform-aws-eks-blueprints", "terraform-google-modules/terraform-google-kubernetes-engine",
                  "Azure/terraform-azurerm-aks", "terraform-google-modules/terraform-google-network",
                  "philips-labs/terraform-aws-github-runner", "futurice/terraform-examples"],
    "Kubernetes": ["prometheus-community/helm-charts", "argoproj/argo-helm", "grafana/helm-charts",
                   "open-telemetry/opentelemetry-helm-charts", "kubeflow/manifests",
                   "GoogleCloudPlatform/kubernetes-engine-samples", "Azure-Samples/aks-store-demo",
                   "dockersamples/example-voting-app"],
    "CI/CD": ["jenkinsci/docker", "jenkinsci/helm-charts", "jenkinsci/kubernetes-plugin",
              "jenkinsci/configuration-as-code-plugin", "jenkins-infra/pipeline-library", "jenkins-infra/jenkins.io",
              "f-droid/fdroidserver", "jenkinsci/pipeline-examples"],
}
# cloned while writing 1.0.7's ML / Terraform / Kubernetes rules: never a holdout
DEV_CLONES = ["pytorch/examples", "karpathy/nanoGPT", "karpathy/minGPT", "lm-sys/FastChat", "huggingface/peft",
              "kubernetes/examples", "GoogleCloudPlatform/microservices-demo", "stefanprodan/podinfo",
              "bridgecrewio/terragoat", "terraform-aws-modules/terraform-aws-rds",
              "hashicorp-education/learn-terraform-provision-eks-cluster"]
K8S_DIR = re.compile(r"(^|/)(k8s|kubernetes|manifests|k8s-specifications)/.*\.ya?ml$")
CI_FILE = re.compile(r"(^|/)Jenkinsfile[^/]*$|^\.gitlab-ci\.yml$|^\.circleci/config\.yml$|(^|/)azure-pipelines\.yml$")
DEP_FILE = re.compile(r"(^|/)(requirements[^/]*\.txt|pyproject\.toml|setup\.py|environment\.ya?ml)$")


def used():
    names = {r["name"] for r in json.loads((B / "repos.json").read_text())["repos"]}
    names |= {r["name"] for r in json.loads((B / "holdout2_repos.json").read_text())["repos"]}
    names |= {a["repo"] for a in json.loads((B / "historical_pool.json").read_text())}
    return {n.lower() for n in names | set(DEV_CLONES)}


def check_infra(name, stack, used_names):
    import base64
    meta = gh(f"repos/{name}")
    if not meta:
        return {"name": name, "reason": "not found"}
    out = {"name": meta["full_name"], "stars": meta["stargazers_count"], "url": meta["html_url"], "branch": meta["default_branch"]}
    if name.lower() in used_names or meta["full_name"].lower() in used_names:
        return {**out, "reason": "already in the benchmark or 1.0.7 development"}
    if meta["archived"]:
        return {**out, "reason": "archived"}
    if datetime.fromisoformat(meta["pushed_at"].replace("Z", "+00:00")) < datetime.now(timezone.utc) - timedelta(days=730):
        return {**out, "reason": "not pushed in the last 2 years"}
    sha = gh(f"repos/{name}/commits/{meta['default_branch']}")["sha"]
    tree = gh(f"repos/{name}/git/trees/{sha}?recursive=1")
    files = [t["path"] for t in tree["tree"] if t["type"] == "blob"]
    out.update(sha=sha, files=len(files), pushed_at=meta["pushed_at"][:10])
    if tree.get("truncated") or not 50 <= len(files) <= 3000:
        return {**out, "reason": f"{len(files)} tracked files (outside 50-3,000)"}
    if stack == "ML":
        for f in sorted((f for f in files if DEP_FILE.search(f)), key=len)[:25]:
            blob = gh(f"repos/{name}/contents/{f}?ref={sha}")
            text = base64.b64decode(blob["content"]).decode("utf-8", "replace") if blob and blob.get("content") else ""
            line = next((ln for ln in text.splitlines() if re.search(r"\btorch\b", ln)), None)
            if line:
                return {**out, "stack": stack, "evidence": f"{f}: {line.strip()[:80]}"}
        return {**out, "reason": "no dependency file names torch"}
    if stack == "Terraform":
        tf = [f for f in files if f.endswith(".tf")]
        return {**out, "stack": stack, "evidence": f"{len(tf)} .tf files"} if len(tf) >= 10 else {**out, "reason": f"{len(tf)} .tf files"}
    if stack == "Kubernetes":
        ev = [f for f in files if re.search(r"(^|/)(Chart\.yaml|kustomization\.ya?ml)$", f) or K8S_DIR.search(f)]
        return {**out, "stack": stack, "evidence": f"{len(ev)} chart/kustomize/manifest files, e.g. {ev[0]}"} if ev \
            else {**out, "reason": "no chart, kustomization or manifest folder"}
    ev = [f for f in files if CI_FILE.search(f)]
    return {**out, "stack": stack, "evidence": ", ".join(ev[:3])} if ev else {**out, "reason": "no Jenkins/GitLab/CircleCI/Azure pipeline file"}


def main():
    names = used()
    h2 = json.loads((B / "holdout2_repos.json").read_text())
    picked2 = {r["name"] for r in h2["repos"]}
    web = {s: [r["name"] for r in rows if r["name"] not in picked2] for s, rows in h2["candidates"].items()}
    checked = {s: [check(n, s, names) for n in ns] for s, ns in web.items()}
    checked |= {s: [check_infra(n, s, names) for n in ns] for s, ns in INFRA.items()}
    repos = []
    for s, rows in checked.items():
        ok = sorted((r for r in rows if "reason" not in r), key=lambda r: r["name"])
        repos.append({**random.Random(42).choice(ok), "set": "HOLDOUT3" if s in web else "HOLDOUT3-INFRA"})
    out = {"selected_on": datetime.now(timezone.utc).strftime("%Y-%m-%d"), "seed": 42,
           "rule": {"HOLDOUT3": h2["rule"], "HOLDOUT3-INFRA": "see PROTOCOL.md, 1.0.7 and holdout 3"},
           "pick": "one per stack: random.Random(42).choice(passers sorted by name)", "repos": repos, "candidates": checked}
    (B / "holdout3_repos.json").write_text(json.dumps(out, indent=1) + "\n")
    for s, rows in checked.items():
        for r in rows:
            print(f"{s:10} {r['name']:44} {r.get('files', ''):>5} {r.get('reason') or 'PASS ' + (r.get('backend_evidence') or r.get('evidence'))}")
    print("picked:", [(r["set"], r["name"]) for r in repos])


if __name__ == "__main__":
    main()
