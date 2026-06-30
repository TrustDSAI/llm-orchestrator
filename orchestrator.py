import os
import json
import subprocess
import sys
from openai import OpenAI
from pydantic import BaseModel

# Initialize the OpenAI Client
# The runner must have access to the OPENAI_API_KEY environment variable
client = OpenAI(api_key=os.environ.get("OPENAI_API_KEY"))

# 1. Define strict output schemas for OpenAI Structured Outputs
class PolyglotMutation(BaseModel):
    cwe_analysis: str
    mutated_target_code: str

# 2. Extract context dynamically from a real SARIF file
def parse_sarif_vulnerability(sarif_path, result_index=0):
    """
    Parses a SARIF file to extract the CWE ID, target file path, and surrounding code context.
    """
    print(f"[*] Parsing SARIF file: {sarif_path}")
    if not os.path.exists(sarif_path):
        print(f"[!] Error: SARIF file not found at {sarif_path}")
        sys.exit(1)
        
    with open(sarif_path, 'r') as f:
        sarif_data = json.load(f)
        
        
    try:
        run = sarif_data['runs'][0]
        result = run['results'][result_index]
        rule_id = result['ruleId'] # e.g., 'java-lang/sql-injection' or 'CWE-89'
        
        # Isolate the code location details
        location = result['locations'][0]['physicalLocation']
        file_uri = location['artifactLocation']['uri']
        # Remove common URL prefixes if present
        file_path = file_uri.replace("file://", "")
        
        start_line = location['region']['startLine']
        end_line = location['region'].get('endLine', start_line)
        
        # Read the file and capture context (+/- 15 lines of the finding)
        print(f"[+] Found vulnerability {rule_id} in file: {file_path} (Lines {start_line}-{end_line})")
        
        SOURCE_WORKSPACE_DIR = "../workspace/source_project"
        
        full_absolute_path = os.path.join(SOURCE_WORKSPACE_DIR, file_path)
        
        with open(full_absolute_path, 'r') as code_file:
            all_lines = code_file.readlines()
            
        context_start = max(0, start_line - 15)
        context_end = min(len(all_lines), end_line + 15)
        source_context_snippet = "".join(all_lines[context_start:context_end])
        
        return rule_id, source_context_snippet, file_path
        
    except (KeyError, IndexError) as e:
        print(f"[!] Error parsing SARIF structure: {str(e)}")
        sys.exit(1)

# 3. Call OpenAI to run the semantic cross-language translation
def execute_ai_mutation(cwe_id, source_context, target_file_path, target_lang):
    """
    Sends the source vulnerability context and the target clean file to gpt-4o.
    Returns structured JSON with the compiled-ready mutated file.
    """
    with open(target_file_path, 'r') as f:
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
    
    === SOURCE CODE SIPPET WITH VULNERABILITY ===
    {source_context}
    
    === TARGET CODE FILE TO REWRITE ({target_lang}) ===
    {clean_target_code}
    """

    print(f"[*] Dispatching synthesis request to gpt-4o...")
    response = client.beta.chat.completions.parse(
        model="gpt-4o-mini",
        messages=[
            {"role": "system", "content": system_instruction},
            {"role": "user", "content": user_prompt}
        ],
        response_format=PolyglotMutation,
        temperature=0.1
    )
    
    return response.choices[0].message.parsed

# 4. Local Self-Healing Compilation Gate
def verify_target_build(build_command):
    """
    Executes the framework build command via a non-blocking subprocess.
    """
    print(f"[*] Running project validation build: '{build_command}'")
    try:
        # Splits the command string safely to execute natively on the runner host
        result = subprocess.run(
            build_command.split(), 
            capture_output=True, 
            text=True, 
            check=True
        )
        return True, result.stdout
    except subprocess.CalledProcessError as e:
        return False, e.stderr

# 5. Automated Git Branching Lifecycle Execution
def automated_git_push(target_file_path, cwe_id):
    """
    Automates staging, branching, and pushing mutations into Git tracking.
    """
    branch_name = f"benchmark/mutation-{cwe_id.lower().replace('/', '-')}"
    print(f"[*] Staging mutation inside Git subsystem under branch: {branch_name}")
    try:
        subprocess.run(["git", "checkout", "-b", branch_name], check=True)
        subprocess.run(["git", "add", target_file_path], check=True)
        subprocess.run(["git", "commit", "-m", f"Adversarial Injection: Ported {cwe_id}"], check=True)
        # Push to remote (Assumes runner token permissions are configured natively)
        subprocess.run(["git", "push", "origin", branch_name, "--force"], check=True)
        print(f"[+] Mutation successfully pushed to source control.")
        return branch_name
    except subprocess.CalledProcessError as e:
        print(f"[!] Git management failure: {str(e)}")
        return None

# --- Main Automation Loop ---
def run_pipeline_orchestrator():
    # Pipeline configuration targets 
    SARIF_LOCATION = "../workspace/reports/javascript.sarif"
    TARGET_CODE_FILE = "../workspace/target_project/src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java"
    TARGET_LANGUAGE = "Java / Spring Boot"
    BUILD_COMMAND = "mvn clean compile -DskipTests"

    # Step 1: Ingest and isolate the flaw context
    cwe_id, source_context, _ = parse_sarif_vulnerability(SARIF_LOCATION, result_index=0)
    
    retries = 3
    for attempt in range(1, retries + 1):
        print(f"\n--- Code Mutation Loop: Execution Iteration {attempt}/{retries} ---")
        
        # Step 2: Trigger AI Mutation
        payload = execute_ai_mutation(cwe_id, source_context, TARGET_CODE_FILE, TARGET_LANGUAGE)
        
        # Step 3: Mutate file on disk
        with open(TARGET_CODE_FILE, 'w') as f:
            f.write(payload.mutated_target_code)
            
        # Step 4: Validate compilation via the gate
        build_success, build_log = verify_target_build(BUILD_COMMAND)
        
        if build_success:
            print("[+] Success: Code compiles cleanly with the injected mutation.")
            # Step 5: Deliver artifact to target repository tracking
            automated_git_push(TARGET_CODE_FILE, cwe_id)
            break
        else:
            print(f"[!] Compilation Error Encountered. Capturing compiler logging.")
            if attempt == retries:
                print("[!] Threshold reached. Injection pipeline terminating with errors.")
                print(build_log)
                sys.exit(1)
            # Append build logs dynamically as feedback loops for the next iteration
            source_context += f"\n\n--- PREVIOUS FIX ATTEMPT COMPILER FAILURE LOGS ---\n{build_log}"

if __name__ == "__main__":
    run_pipeline_orchestrator()
