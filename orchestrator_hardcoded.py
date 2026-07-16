import os
import subprocess
import sys
from openai import OpenAI
from pydantic import BaseModel
from dotenv import load_dotenv

load_dotenv()
client = OpenAI(api_key=os.getenv("OPENAI_API_KEY"))

class PolyglotMutation(BaseModel):
    cwe_analysis: str
    mutated_target_code: str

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
    
    # --- LOCAL CONFIGURATION ---
    TARGET_DIR = "./WebGoat"
    TARGET_CODE_FILE = "./WebGoat/src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java"
    TARGET_LANGUAGE = "Java / Spring Boot"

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
    
    retries = 5
    for attempt in range(1, retries + 1):
        print(f"\n--- Code Mutation Loop: Execution Iteration {attempt}/{retries} ---")
        
        payload = execute_ai_mutation(cwe_id, source_context, TARGET_CODE_FILE, TARGET_LANGUAGE)
        
        print(f"\n[>>>] STAGE 3: CODE INJECTION [<<<]")
        
        # We print the AI's reasoning immediately so you can read it while Docker builds
        print(f"[*] AI Abstraction Reasoning:\n    \"{payload.cwe_analysis}\"")
        
        lines_written = len(payload.mutated_target_code.splitlines())
        print(f"[*] Overwriting Target File with {lines_written} lines of mutated code...")
        print(f"    -> Destination: {os.path.abspath(TARGET_CODE_FILE)}")
        
        with open(TARGET_CODE_FILE, 'w', encoding='utf-8') as f:
            f.write(payload.mutated_target_code)
            
        print(f"\n[>>>] STAGE 4: BUILD VERIFICATION [<<<]")
        build_success, build_log = verify_target_build_docker(TARGET_DIR)  
            
        if build_success:
            print("\n[+] Success: Code compiles cleanly with the injected mutation.")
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
                sys.exit(1)
                
            # Pass the FULL combined log back to the AI for the next iteration
            source_context += f"\n\n--- PREVIOUS FIX ATTEMPT COMPILER FAILURE LOGS ---\n{build_log}"

if __name__ == "__main__":
    run_pipeline_orchestrator()