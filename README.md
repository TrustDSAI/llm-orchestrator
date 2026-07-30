# thesis-orchestrator

## Usage

Run the orchestrator with `--help` to see all available options:

```powershell
python orchestrator_hardcoded.py --help
```

### Arguments

- `--cwe-id` - CWE identifier to inject.
- `--target-file` - Path to the target file to overwrite and commit.
- `--target-language` - Target language label used in the AI prompt.
- `--target-repo-name` - GitHub repository name used for CI dispatch.
- `--target-repo-url` - Expected Git remote URL for the target checkout.
- `--target-dir` - Optional target repository root. If omitted, the repo root is inferred from `--target-file`.
- `--retries` - Number of AI/build retry attempts.

### Examples

```powershell
python orchestrator_hardcoded.py --cwe-id "CWE-79: Improper Neutralization of Input During Web Page Generation" --target-file "./WebGoat/src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java"
```

```powershell
python orchestrator_hardcoded.py --cwe-id "CWE-22: Path Traversal" --target-file "./WebGoat/src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java" --retries 3
```

## Parallel Runs

Use [`run_orchestrators_parallel.sh`](./run_orchestrators_parallel.sh) to launch multiple CWE runs in parallel. Each job gets its own temporary clone of the target repo, so the runs do not fight over the same working tree.

Job format:

```text
CWE_ID|SOURCE_CONTEXT_FILE|TARGET_FILE_RELATIVE_TO_REPO_ROOT|RETRIES
```

Example `jobs.txt`:

```text
CWE-89: SQL Injection|juice-shop/routes/login.ts|src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java|3
CWE-16: Configuration|WebGoat/src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java|src/main/java/org/owasp/webgoat/lessons/securitymisconfiguration/ConfigHardeningTask.java|3
```

Run it with:

```bash
bash run_orchestrators_parallel.sh -f jobs.txt -j 2
```


## Normalise Run Data

After running the orchestrator, you can normalise the scanner results into a consistent format using `normalize_scanner_results.py`. This script takes the directory containing the raw results and an output directory for the normalised data.

```powershell
python .\normalize_scanner_results.py --results-dir .\results --output-dir .\results\normalized
```