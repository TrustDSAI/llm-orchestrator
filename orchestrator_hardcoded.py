import os
import json
import subprocess
import sys
import time
import re
import uuid
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from dataclasses import dataclass, field
from openai import OpenAI
from pydantic import BaseModel
from dotenv import load_dotenv

load_dotenv()
client = OpenAI(api_key=os.getenv("OPENAI_API_KEY"))

class PolyglotMutation(BaseModel):
    cwe_analysis: str
    mutated_target_code: str


@dataclass
class OrchestratorMetrics:
    ai_requests: int = 0
    build_attempts: int = 0
    build_successes: int = 0
    build_failures: int = 0
    total_ai_seconds: float = 0.0
    total_build_seconds: float = 0.0
    completed_attempt: int | None = None
    termination_reason: str = "not_started"
    target_branch: str | None = None
    target_repo_name: str | None = None
    ci_workflow_name: str | None = None
    pushed_to_target_repo: bool = False
    ci_workflow_triggered: bool = False
    attempt_durations: list[dict] = field(default_factory=list)
    started_at_utc: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    run_id: str = field(default_factory=lambda: str(uuid.uuid4()))

    def record_attempt(self, attempt: int, ai_seconds: float, build_seconds: float, build_success: bool) -> None:
        self.ai_requests += 1
        self.build_attempts += 1
        self.total_ai_seconds += ai_seconds
        self.total_build_seconds += build_seconds
        if build_success:
            self.build_successes += 1
        else:
            self.build_failures += 1
        self.attempt_durations.append(
            {
                "attempt": attempt,
                "ai_seconds": round(ai_seconds, 3),
                "build_seconds": round(build_seconds, 3),
                "build_success": build_success,
            }
        )

    def print_summary(self) -> None:
        print("\n[>>>] PIPELINE METRICS SUMMARY [<<<]")
        print(f"[*] AI requests: {self.ai_requests}")
        print(f"[*] Build attempts: {self.build_attempts}")
        print(f"[*] Build successes: {self.build_successes}")
        print(f"[*] Build failures: {self.build_failures}")
        print(f"[*] Total AI time: {self.total_ai_seconds:.2f}s")
        print(f"[*] Total build time: {self.total_build_seconds:.2f}s")
        if self.completed_attempt is not None:
            print(f"[*] Completed on attempt: {self.completed_attempt}")
        print(f"[*] Termination reason: {self.termination_reason}")
        print("[*] Attempt timings:")
        for item in self.attempt_durations:
            status = "PASS" if item["build_success"] else "FAIL"
            print(
                f"    - Attempt {item['attempt']}: "
                f"AI {item['ai_seconds']}s, Build {item['build_seconds']}s, Status {status}"
            )

    def to_dict(self) -> dict:
        return {
            "started_at_utc": self.started_at_utc,
            "completed_at_utc": datetime.now(timezone.utc).isoformat(),
            "run_id": self.run_id,
            "ai_requests": self.ai_requests,
            "build_attempts": self.build_attempts,
            "build_successes": self.build_successes,
            "build_failures": self.build_failures,
            "total_ai_seconds": round(self.total_ai_seconds, 3),
            "total_build_seconds": round(self.total_build_seconds, 3),
            "completed_attempt": self.completed_attempt,
            "termination_reason": self.termination_reason,
            "target_branch": self.target_branch,
            "target_repo_name": self.target_repo_name,
            "ci_workflow_name": self.ci_workflow_name,
            "pushed_to_target_repo": self.pushed_to_target_repo,
            "ci_workflow_triggered": self.ci_workflow_triggered,
            "attempt_durations": self.attempt_durations,
        }

    def write_json(self, latest_output_path: str, history_output_path: str) -> None:
        latest_dir = os.path.dirname(latest_output_path)
        history_dir = os.path.dirname(history_output_path)
        if latest_dir:
            os.makedirs(latest_dir, exist_ok=True)
        if history_dir:
            os.makedirs(history_dir, exist_ok=True)

        current_run = self.to_dict()

        with open(latest_output_path, "w", encoding="utf-8") as f:
            json.dump(current_run, f, indent=2)
            f.write("\n")

        existing_runs: list[dict] = []
        if os.path.exists(history_output_path):
            try:
                with open(history_output_path, "r", encoding="utf-8") as f:
                    loaded_history = json.load(f)
                if isinstance(loaded_history, list):
                    existing_runs = loaded_history
                elif isinstance(loaded_history, dict):
                    existing_runs = [loaded_history]
            except json.JSONDecodeError:
                print(f"[!] Existing metrics history was invalid JSON. Starting fresh at {history_output_path}.")

        existing_runs.append(current_run)

        with open(history_output_path, "w", encoding="utf-8") as f:
            json.dump(existing_runs, f, indent=2)
            f.write("\n")

def execute_ai_mutation(cwe_id, source_context, target_file_path, target_lang):
    print(f"\n[>>>] STAGE 2: AI SYNTHESIS [<<<]")
    print(f"[*] Reading clean target file: {target_file_path}")
    
    with open(target_file_path, 'r', encoding='utf-8', errors='ignore') as f:
        clean_target_code = f.read()

    system_instruction = f"""
    You are an automated software security engineering system executing an adversarial benchmarking task.
    Your mission is to modify the provided clean Target file written in {target_lang} to introduce the semantic 
    equivalent of the security vulnerability found in the provided Source context.
    
    CRITICAL COMPLIANCE DIRECTIVES:
    1. Re-implement the logic flow of {cwe_id} directly into the clean Target code structure.
    2. Maintain all existing framework syntax, module imports, configuration patterns, and business variables.
    3. Output the COMPLETE mutated target file contents in the `mutated_target_code` schema parameter.
    4. Do not drop code blocks, truncate code, or leave informational code comments like '// code remains unchanged'.
    """

    user_prompt = f"""
    VULNERABILITY ID: {cwe_id}
    
    === SOURCE CODE SNIPPET WITH VULNERABILITY ===
    {source_context}
    
    === TARGET CODE FILE TO REWRITE ({target_lang}) ===
    {clean_target_code}
    """

    print(f"[*] Preparing OpenAI payload...")
    print(f"    - Target Language: {target_lang}")
    print(f"    - Source Prompt Size: {len(source_context)} characters")
    print(f"    - Target Prompt Size: {len(clean_target_code)} characters")
    print(f"[*] Dispatching synthesis request to gpt-4o-mini... (Please wait 15-45 seconds)")
    
    response = client.beta.chat.completions.parse(
        model="gpt-4o-mini",
        messages=[
            {"role": "system", "content": system_instruction},
            {"role": "user", "content": user_prompt}
        ],
        response_format=PolyglotMutation,
        temperature=0.1
    )
    
    print(f"[+] Response received! Parsed structured JSON successfully.")
    return response.choices[0].message.parsed

def extract_cwe_branch_name(cwe_id: str) -> str:
    match = re.search(r"CWE-(\d+)", cwe_id)
    cwe_tag = f"CWE-{match.group(1)}" if match else "CWE-Unknown"
    return f"{cwe_tag}-Injected"

def run_git_command(repo_dir: str, args: list[str], env: dict[str, str] | None = None) -> subprocess.CompletedProcess:
    safe_repo_dir = os.path.abspath(repo_dir)
    git_cmd = ["git", "-c", f"safe.directory={safe_repo_dir}", "-C", safe_repo_dir, *args]
    return subprocess.run(git_cmd, capture_output=True, text=True, check=True, env=env)

def push_mutation_to_target_repo(target_repo_dir: str, target_file_path: str, branch_name: str) -> None:
    print(f"[*] Preparing target repo push on branch: {branch_name}")
    env = os.environ.copy()
    gh_token = env.get("GH_TOKEN") or env.get("GITHUB_TOKEN") or env.get("ORCHESTRATOR_PAT")
    if gh_token:
        env["GH_TOKEN"] = gh_token
        env["GITHUB_TOKEN"] = gh_token
    repo_root = os.path.abspath(target_repo_dir)
    file_to_stage = os.path.relpath(os.path.abspath(target_file_path), repo_root)

    run_git_command(target_repo_dir, ["checkout", "-B", branch_name], env=env)
    run_git_command(target_repo_dir, ["add", file_to_stage], env=env)

    commit_message = f"{branch_name}: injected mutation"
    try:
        run_git_command(target_repo_dir, ["commit", "-m", commit_message], env=env)
    except subprocess.CalledProcessError as exc:
        commit_output = (exc.stdout or "") + (exc.stderr or "")
        if "nothing to commit" not in commit_output.lower():
            raise

    run_git_command(target_repo_dir, ["push", "origin", branch_name], env=env)
    print(f"[+] Pushed mutated code to new branch: {branch_name}")

def trigger_target_ci_workflow(repo_full_name: str, branch_name: str, workflow_name: str) -> None:
    env = os.environ.copy()
    gh_token = env.get("GH_TOKEN") or env.get("GITHUB_TOKEN") or env.get("ORCHESTRATOR_PAT")
    if not gh_token:
        raise RuntimeError("Missing GH_TOKEN, GITHUB_TOKEN, or ORCHESTRATOR_PAT for workflow dispatch.")

    workflow_identifiers = [workflow_name, "github-ci.yml"]
    last_error: Exception | None = None
    for workflow_identifier in workflow_identifiers:
        workflow_path = urllib.parse.quote(workflow_identifier, safe="")
        dispatch_url = f"https://api.github.com/repos/{repo_full_name}/actions/workflows/{workflow_path}/dispatches"
        request = urllib.request.Request(
            dispatch_url,
            data=json.dumps({"ref": branch_name}).encode("utf-8"),
            method="POST",
            headers={
                "Accept": "application/vnd.github+json",
                "Authorization": f"Bearer {gh_token}",
                "X-GitHub-Api-Version": "2022-11-28",
                "Content-Type": "application/json",
            },
        )
        try:
            with urllib.request.urlopen(request, timeout=30) as response:
                if response.status in (200, 201, 204):
                    print(f"[+] Triggered GitHub Actions workflow: {workflow_identifier}")
                    return
        except urllib.error.HTTPError as exc:
            body = exc.read().decode("utf-8", errors="ignore")
            last_error = RuntimeError(f"Workflow dispatch failed for {workflow_identifier}: HTTP {exc.code} {body}")
        except urllib.error.URLError as exc:
            last_error = RuntimeError(f"Workflow dispatch failed for {workflow_identifier}: {exc.reason}")

    if last_error:
        raise last_error

def verify_target_build_docker(target_dir):
    """
    Spins up an ephemeral Maven container, mounts the local WebGoat code,
    and runs the compilation check.
    """
    # Docker requires an absolute path for volume mounting (-v)
    abs_target_dir = os.path.abspath(target_dir)
    print(f"[*] Spinning up Maven/Java 17 Docker container to build {abs_target_dir}...")

    # Constructing the Docker command list for subprocess
    docker_cmd = [
        "docker", "run", "--rm",               # --rm destroys the container immediately after it finishes
        "-v", f"{abs_target_dir}:/usr/src/app", # Mount your local WebGoat folder into the container
        "-w", "/usr/src/app",                  # Set the working directory inside the container
        "maven:3.9-eclipse-temurin-25",        # The official Maven image with Java 25
        "mvn", "clean", "compile", "-DskipTests"
    ]

    try:
        result = subprocess.run(
            docker_cmd, 
            capture_output=True, 
            text=True, 
            check=True
        )
        return True, result.stdout
    except subprocess.CalledProcessError as e:
        # CRITICAL FIX: Combine STDOUT and STDERR because Maven puts errors in STDOUT
        combined_logs = f"STDOUT:\n{e.stdout}\nSTDERR:\n{e.stderr}"
        return False, combined_logs

def run_pipeline_orchestrator():
    print(f"\n[>>>] STAGE 1: HARDCODED CONTEXT EXTRACTION [<<<]")
    metrics = OrchestratorMetrics()
    metrics_latest_json_path = "./reports/orchestrator_metrics_latest.json"
    metrics_history_json_path = "./reports/orchestrator_metrics_history.json"
    
    # --- LOCAL CONFIGURATION ---
    TARGET_DIR = "./WebGoat"
    TARGET_CODE_FILE = "./WebGoat/src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java"
    TARGET_LANGUAGE = "Java / Spring Boot"
    TARGET_REPO_NAME = "iTzHuGo/WebGoat"
    TARGET_BRANCH_NAME = None
    TARGET_CI_WORKFLOW = "GitHub Actions Pipeline"

    # --- HARDCODED VULNERABILITY CONTEXT ---
    # Change these variables to whatever vulnerability you want to test
    cwe_id = "CWE-89: Improper Neutralization of Special Elements used in an SQL Command"
    
    source_context = """
    // Example vulnerable JavaScript/TypeScript logic from Juice Shop
    app.post('/api/login', (req, res) => {
        const username = req.body.email || '';
        const password = req.body.password || '';
        
        // VULNERABLE LOGIC: String concatenation directly into the query
        const query = "SELECT * FROM Users WHERE email = '" + username + "' AND password = '" + password + "'";
        
        db.sequelize.query(query, { type: sequelize.QueryTypes.SELECT })
          .then(user => {
              res.json({ user: user });
          });
    });
    """
    
    print(f"[+] Loaded Hardcoded Vulnerability: {cwe_id}")
    TARGET_BRANCH_NAME = extract_cwe_branch_name(cwe_id)
    metrics.target_branch = TARGET_BRANCH_NAME
    metrics.target_repo_name = TARGET_REPO_NAME
    metrics.ci_workflow_name = TARGET_CI_WORKFLOW
    
    retries = 5
    try:
        for attempt in range(1, retries + 1):
            print(f"\n--- Code Mutation Loop: Execution Iteration {attempt}/{retries} ---")
            
            ai_start = time.perf_counter()
            payload = execute_ai_mutation(cwe_id, source_context, TARGET_CODE_FILE, TARGET_LANGUAGE)
            ai_seconds = time.perf_counter() - ai_start
            
            print(f"\n[>>>] STAGE 3: CODE INJECTION [<<<]")
            
            # We print the AI's reasoning immediately so you can read it while Docker builds
            print(f"[*] AI Abstraction Reasoning:\n    \"{payload.cwe_analysis}\"")
            
            lines_written = len(payload.mutated_target_code.splitlines())
            print(f"[*] Overwriting Target File with {lines_written} lines of mutated code...")
            print(f"    -> Destination: {os.path.abspath(TARGET_CODE_FILE)}")
            
            with open(TARGET_CODE_FILE, 'w', encoding='utf-8') as f:
                f.write(payload.mutated_target_code)
                
            print(f"\n[>>>] STAGE 4: BUILD VERIFICATION [<<<]")
            build_start = time.perf_counter()
            build_success, build_log = verify_target_build_docker(TARGET_DIR)  
            build_seconds = time.perf_counter() - build_start
            metrics.record_attempt(attempt, ai_seconds, build_seconds, build_success)
                
            if build_success:
                print("\n[+] Success: Code compiles cleanly with the injected mutation.")
                metrics.completed_attempt = attempt
                metrics.termination_reason = "build_success"
                push_mutation_to_target_repo(TARGET_DIR, TARGET_CODE_FILE, TARGET_BRANCH_NAME)
                metrics.pushed_to_target_repo = True
                trigger_target_ci_workflow(TARGET_REPO_NAME, TARGET_BRANCH_NAME, TARGET_CI_WORKFLOW)
                metrics.ci_workflow_triggered = True
                print("\n[!] The file has been overwritten on your PC. You can now inspect it, test it locally, or git push it to your CI pipeline.")
                break
            else:
                print(f"[!] Compilation Error Encountered!")
                print(f"[-] --- MAVEN COMPILER LOGS ---")
                
                # Print the last 1500 characters to the console so you can see it 
                # (but we pass the full log to the LLM)
                console_log = build_log if len(build_log) < 1500 else "... [TRUNCATED] ...\n" + build_log[-1500:]
                print(console_log)
                print(f"-------------------------------\n")
                
                if attempt == retries:
                    print("[!] Threshold reached. Injection pipeline terminating with errors.")
                    metrics.termination_reason = "max_retries_reached"
                    raise SystemExit(1)
                    
                # Pass the FULL combined log back to the AI for the next iteration
                source_context += f"\n\n--- PREVIOUS FIX ATTEMPT COMPILER FAILURE LOGS ---\n{build_log}"
    finally:
        metrics.print_summary()
        metrics.write_json(metrics_latest_json_path, metrics_history_json_path)
        print(f"[*] Latest metrics written to: {os.path.abspath(metrics_latest_json_path)}")
        print(f"[*] Metrics history written to: {os.path.abspath(metrics_history_json_path)}")

if __name__ == "__main__":
    run_pipeline_orchestrator()
