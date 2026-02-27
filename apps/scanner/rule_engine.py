import re
import ast
import json
from typing import List, Dict, Any, Optional
from dataclasses import dataclass, asdict
from enum import Enum

class SeverityLevel(Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium" 
    LOW = "low"
    INFO = "info"

@dataclass
class SecurityIssue:
    title: str
    severity: SeverityLevel
    description: str
    impact: str
    fix: str
    line_number: Optional[int] = None
    code_snippet: Optional[str] = None
    cwe_id: Optional[str] = None
    cvss_score: Optional[float] = None

@dataclass
class ScanResult:
    overall_severity: SeverityLevel
    issues: List[SecurityIssue]
    scan_summary: Dict[str, int]
    scan_duration_ms: int
    lines_analyzed: int
    languages_detected: List[str]

class SecurityAnalyzer:
    """
    Advanced security analyzer with multiple detection patterns and context awareness.
    """
    
    # Comprehensive pattern database with CWE mappings
    PATTERNS = {
        'sql_injection': {
            'patterns': [
                (r'SELECT.*?\+.*?FROM', 'String concatenation in SQL query'),
                (r'EXEC\s*\(.*?\+\s*\)', 'Dynamic SQL execution'),
                (r'cursor\.execute\(.*?%.*?\)', 'String formatting in SQL'),
                (r'WHERE\s*.*?=\s*[\'"]\s*\+\s*', 'Concatenated WHERE clause'),
                (r'SELECT\s+.*?\$\{.*?\}', 'Template injection in SQL'),
            ],
            'severity': SeverityLevel.HIGH,
            'cwe': 'CWE-89',
            'cvss': 8.5,
            'impact': 'Attackers can bypass authentication, extract data, or perform privilege escalation.',
            'fix': 'Use parameterized queries, prepared statements, or an ORM with proper escaping.'
        },
        
        'command_injection': {
            'patterns': [
                (r'os\.system\(.*?\+.*?\)', 'Command injection via os.system'),
                (r'subprocess\.call\(.*?shell=True.*?\)', 'Shell=True in subprocess'),
                (r'exec\(.*?\)', 'Arbitrary code execution'),
                (r'eval\(.*?\)', 'Dynamic code evaluation'),
                (r'`.*?\$.*?`', 'Shell command substitution'),
                (r'Popen\(.*?shell=True.*?\)', 'Shell=True in Popen'),
            ],
            'severity': SeverityLevel.CRITICAL,
            'cwe': 'CWE-78',
            'cvss': 9.8,
            'impact': 'Remote attackers can execute arbitrary commands on the server.',
            'fix': 'Avoid shell=True, use safe APIs, validate and sanitize all inputs.'
        },
        
        'hardcoded_secrets': {
            'patterns': [
                (r'password\s*=\s*[\'\"][^\'\"]+[\'\"]', 'Hardcoded password'),
                (r'api[_-]?key\s*=\s*[\'\"][^\'\"]+[\'\"]', 'Hardcoded API key'),
                (r'secret\s*=\s*[\'\"][^\'\"]+[\'\"]', 'Hardcoded secret'),
                (r'token\s*=\s*[\'\"][^\'\"]+[\'\"]', 'Hardcoded token'),
                (r'aws_access_key.*?=.*?[\'\"][A-Z0-9]{20}[\'\"]', 'AWS access key'),
                (r'-----BEGIN RSA PRIVATE KEY-----', 'Embedded private key'),
            ],
            'severity': SeverityLevel.HIGH,
            'cwe': 'CWE-798',
            'cvss': 7.5,
            'impact': 'Credentials can be exposed in source code, leading to unauthorized access.',
            'fix': 'Use environment variables, secrets management services, or vault solutions.'
        },
        
        'xss_vulnerabilities': {
            'patterns': [
                (r'innerHTML\s*=\s*.*?\+', 'Unsafe innerHTML assignment'),
                (r'document\.write\(.*?\+', 'Unsafe document.write'),
                (r'\.html\(.*?\+.*?\)', 'jQuery HTML injection'),
                (r'eval\(.*?\)', 'Eval with user input'),
                (r'location\.hash.*?\+', 'DOM-based XSS'),
                (r'setTimeout\(.*?\+.*?\)', 'Dynamic code in setTimeout'),
            ],
            'severity': SeverityLevel.MEDIUM,
            'cwe': 'CWE-79',
            'cvss': 6.5,
            'impact': 'Attackers can inject malicious scripts into web pages viewed by users.',
            'fix': 'Use textContent instead of innerHTML, implement CSP, escape user input.'
        },
        
        'insecure_deserialization': {
            'patterns': [
                (r'pickle\.loads\(', 'Pickle deserialization'),
                (r'yaml\.load\(.*?\)', 'Unsafe YAML loading'),
                (r'json\.loads\(.*?\)', 'JSON without validation'),
                (r'marshal\.loads\(', 'Marshal deserialization'),
                (r'cPickle\.loads\(', 'C-based pickle deserialization'),
            ],
            'severity': SeverityLevel.HIGH,
            'cwe': 'CWE-502',
            'cvss': 8.0,
            'impact': 'Attackers can execute arbitrary code or cause denial of service.',
            'fix': 'Use safe deserialization libraries, implement integrity checks.'
        },
        
        'path_traversal': {
            'patterns': [
                (r'open\(.*?\+.*?\)', 'File path concatenation'),
                (r'\.\./.*?\.\./', 'Directory traversal pattern'),
                (r'os\.path\.join\(.*?\,.*?\.\.', 'Unsafe path joining'),
                (r'\.\.\\\\', 'Windows path traversal'),
            ],
            'severity': SeverityLevel.HIGH,
            'cwe': 'CWE-22',
            'cvss': 7.5,
            'impact': 'Attackers can read arbitrary files on the system.',
            'fix': 'Use path canonicalization, validate file paths against a whitelist.'
        },
        
        'insecure_crypto': {
            'patterns': [
                (r'md5\(', 'Weak hash algorithm - MD5'),
                (r'sha1\(', 'Weak hash algorithm - SHA1'),
                (r'DES\.new\(', 'Weak encryption - DES'),
                (r'RC4', 'Weak encryption - RC4'),
                (r'random\.randint\(', 'Insecure random for crypto'),
            ],
            'severity': SeverityLevel.MEDIUM,
            'cwe': 'CWE-327',
            'cvss': 5.0,
            'impact': 'Weak cryptography can be broken, compromising data protection.',
            'fix': 'Use modern algorithms like SHA-256, AES-256-GCM, and CSPRNG.'
        },
        
        'information_exposure': {
            'patterns': [
                (r'print\(.*?password.*?\)', 'Printing sensitive data'),
                (r'console\.log\(.*?secret.*?\)', 'Logging secrets'),
                (r'logger\.info\(.*?key.*?\)', 'Logging sensitive information'),
                (r'stack trace.*?print', 'Exposing stack traces'),
            ],
            'severity': SeverityLevel.MEDIUM,
            'cwe': 'CWE-200',
            'cvss': 4.5,
            'impact': 'Sensitive information may be exposed in logs or outputs.',
            'fix': 'Remove debug prints, implement proper logging levels.'
        },
        
        'race_conditions': {
            'patterns': [
                (r'check.*?then.*?write', 'TOCTOU pattern'),
                (r'if.*?exists.*?:.*?open', 'Race condition in file operations'),
                (r'threading.*?shared.*?without.*?lock', 'Unprotected shared data'),
            ],
            'severity': SeverityLevel.MEDIUM,
            'cwe': 'CWE-362',
            'cvss': 5.5,
            'impact': 'Concurrent operations may lead to inconsistent state.',
            'fix': 'Use locks, atomic operations, or transaction mechanisms.'
        },
        
        'ssrf_vulnerabilities': {
            'patterns': [
                (r'requests\.get\(.*?user.*?\)', 'User-controlled URL request'),
                (r'urllib\.request.*?\+.*?', 'Dynamic URL construction'),
                (r'http\.request\(.*?url.*?\)', 'Unvalidated URL parameter'),
            ],
            'severity': SeverityLevel.HIGH,
            'cwe': 'CWE-918',
            'cvss': 8.0,
            'impact': 'Attackers can make requests to internal systems.',
            'fix': 'Implement URL allowlist, validate and sanitize URLs.'
        }
    }

    def __init__(self, code: str, filename: str = None):
        self.code = code
        self.filename = filename
        self.lines = code.split('\n')
        self.issues = []
        self.detected_languages = self._detect_languages()

    def _detect_languages(self) -> List[str]:
        """Detect programming languages present in the code."""
        languages = []
        patterns = {
            'python': [r'import\s+\w+', r'def\s+\w+\s*\(', r'class\s+\w+:', r'if\s+__name__\s*=='],
            'javascript': [r'const\s+\w+\s*=', r'let\s+\w+\s*=', r'function\s*\w+\s*\(', r'=>'],
            'java': [r'public\s+class', r'private\s+\w+', r'System\.out\.', r'@Override'],
            'php': [r'<\?php', r'\$\w+\s*=', r'echo\s+', r'function\s+\w+\s*\('],
            'ruby': [r'def\s+\w+', r'require\s+[\'"]', r'attr_accessor', r'@@\w+'],
            'go': [r'package\s+\w+', r'func\s+\w+\(', r'import\s+\(', r'go\s+func'],
            'rust': [r'fn\s+\w+\(', r'let\s+mut', r'impl\s+\w+', r'println!'],
        }
        
        for lang, lang_patterns in patterns.items():
            for pattern in lang_patterns:
                if re.search(pattern, self.code, re.MULTILINE):
                    languages.append(lang)
                    break
                    
        return languages or ['unknown']

    def _get_line_number(self, pattern: str, start_pos: int) -> int:
        """Get line number for a matched pattern position."""
        line_count = self.code[:start_pos].count('\n') + 1
        return line_count

    def _get_code_snippet(self, line_number: int, context_lines: int = 2) -> str:
        """Extract code snippet around the issue."""
        start = max(0, line_number - context_lines - 1)
        end = min(len(self.lines), line_number + context_lines)
        snippet = self.lines[start:end]
        return '\n'.join(f"{i+1}: {line}" for i, line in enumerate(snippet, start=start))

    def scan(self) -> ScanResult:
        """Perform comprehensive security scan."""
        import time
        start_time = time.time()
        
        # Pattern-based scanning
        for vuln_type, config in self.PATTERNS.items():
            for pattern, description in config['patterns']:
                try:
                    for match in re.finditer(pattern, self.code, re.IGNORECASE | re.MULTILINE):
                        line_number = self._get_line_number(pattern, match.start())
                        
                        issue = SecurityIssue(
                            title=vuln_type.replace('_', ' ').title(),
                            severity=config['severity'],
                            description=description,
                            impact=config['impact'],
                            fix=config['fix'],
                            line_number=line_number,
                            code_snippet=self._get_code_snippet(line_number),
                            cwe_id=config.get('cwe'),
                            cvss_score=config.get('cvss')
                        )
                        self.issues.append(issue)
                        
                except re.error:
                    continue  # Skip invalid regex patterns

        # Static analysis for Python files
        if 'python' in self.detected_languages:
            self._analyze_python_ast()
        
        # Determine overall severity
        overall = self._calculate_overall_severity()
        
        # Generate summary
        summary = self._generate_summary()
        
        scan_duration = int((time.time() - start_time) * 1000)
        
        return ScanResult(
            overall_severity=overall,
            issues=self.issues,
            scan_summary=summary,
            scan_duration_ms=scan_duration,
            lines_analyzed=len(self.lines),
            languages_detected=self.detected_languages
        )

    def _analyze_python_ast(self):
        """Perform AST-based analysis for Python code."""
        try:
            tree = ast.parse(self.code)
            
            for node in ast.walk(tree):
                # Check for exec/eval
                if isinstance(node, ast.Call):
                    if isinstance(node.func, ast.Name):
                        if node.func.id in ['exec', 'eval']:
                            issue = SecurityIssue(
                                title='Dynamic Code Execution',
                                severity=SeverityLevel.HIGH,
                                description=f'Use of {node.func.id}() allows arbitrary code execution',
                                impact='Remote attackers can execute malicious code on the server.',
                                fix='Avoid exec/eval. Use safe alternatives like ast.literal_eval().',
                                line_number=node.lineno,
                                code_snippet=self._get_code_snippet(node.lineno),
                                cwe_id='CWE-95',
                                cvss_score=8.5
                            )
                            self.issues.append(issue)
                
                # Check for unsafe imports
                if isinstance(node, ast.Import) or isinstance(node, ast.ImportFrom):
                    for alias in node.names:
                        if alias.name in ['pickle', 'cPickle', 'marshal']:
                            issue = SecurityIssue(
                                title='Insecure Deserialization Module',
                                severity=SeverityLevel.HIGH,
                                description=f'Import of unsafe deserialization module: {alias.name}',
                                impact='May lead to arbitrary code execution during deserialization.',
                                fix='Use safe alternatives or implement integrity checks.',
                                line_number=node.lineno,
                                code_snippet=self._get_code_snippet(node.lineno),
                                cwe_id='CWE-502',
                                cvss_score=8.0
                            )
                            self.issues.append(issue)
                            
        except SyntaxError:
            pass  # Not valid Python code

    def _calculate_overall_severity(self) -> SeverityLevel:
        """Calculate overall severity based on found issues."""
        if not self.issues:
            return SeverityLevel.LOW
            
        severity_scores = {
            SeverityLevel.CRITICAL: 4,
            SeverityLevel.HIGH: 3,
            SeverityLevel.MEDIUM: 2,
            SeverityLevel.LOW: 1,
            SeverityLevel.INFO: 0
        }
        
        max_severity = max((issue.severity for issue in self.issues), 
                          key=lambda s: severity_scores[s])
        return max_severity

    def _generate_summary(self) -> Dict[str, int]:
        """Generate summary statistics of findings."""
        summary = {
            'critical': 0,
            'high': 0,
            'medium': 0,
            'low': 0,
            'info': 0,
            'total': len(self.issues)
        }
        
        for issue in self.issues:
            summary[issue.severity.value] += 1
            
        return summary

    def generate_report(self, format: str = 'json') -> str:
        """Generate formatted report of findings."""
        result = self.scan()
        
        if format == 'json':
            report = {
                'scan_summary': {
                    'overall_severity': result.overall_severity.value,
                    'duration_ms': result.scan_duration_ms,
                    'lines_analyzed': result.lines_analyzed,
                    'languages': result.languages_detected,
                    **result.scan_summary
                },
                'findings': [
                    {
                        'title': issue.title,
                        'severity': issue.severity.value,
                        'description': issue.description,
                        'impact': issue.impact,
                        'fix': issue.fix,
                        'location': {
                            'line': issue.line_number,
                            'snippet': issue.code_snippet
                        },
                        'cwe': issue.cwe_id,
                        'cvss': issue.cvss_score
                    }
                    for issue in result.issues
                ]
            }
            return json.dumps(report, indent=2)
        
        elif format == 'markdown':
            md = f"# Security Scan Results\n\n"
            md += f"## Summary\n"
            md += f"- **Overall Severity:** {result.overall_severity.value.upper()}\n"
            md += f"- **Lines Analyzed:** {result.lines_analyzed}\n"
            md += f"- **Languages Detected:** {', '.join(result.languages_detected)}\n"
            md += f"- **Scan Duration:** {result.scan_duration_ms}ms\n\n"
            
            md += f"## Issues Found ({len(result.issues)})\n\n"
            for i, issue in enumerate(result.issues, 1):
                md += f"### {i}. {issue.title}\n"
                md += f"- **Severity:** {issue.severity.value.upper()}\n"
                md += f"- **CWE:** {issue.cwe_id or 'N/A'}\n"
                md += f"- **CVSS:** {issue.cvss_score or 'N/A'}\n"
                md += f"- **Description:** {issue.description}\n"
                md += f"- **Impact:** {issue.impact}\n"
                md += f"- **Fix:** {issue.fix}\n"
                if issue.line_number:
                    md += f"- **Location:** Line {issue.line_number}\n"
                    md += f"\n```python\n{issue.code_snippet}\n```\n"
                md += "\n---\n\n"
            
            return md
        
        return str(result)

# Enhanced main function for backward compatibility
def analyze_code(code: str, filename: str = None) -> Dict[str, Any]:
    """
    Enhanced code analysis function with comprehensive security scanning.
    
    Args:
        code: Source code to analyze
        filename: Optional filename for context
    
    Returns:
        Dictionary containing scan results with detailed findings
    """
    analyzer = SecurityAnalyzer(code, filename)
    result = analyzer.scan()
    
    # Convert to dictionary format for backward compatibility
    return {
        "overall_severity": result.overall_severity.value,
        "issues": [
            {
                "title": issue.title,
                "severity": issue.severity.value,
                "description": issue.description,
                "impact": issue.impact,
                "fix": issue.fix,
                "line_number": issue.line_number,
                "code_snippet": issue.code_snippet,
                "cwe_id": issue.cwe_id,
                "cvss_score": issue.cvss_score
            }
            for issue in result.issues
        ],
        "summary": result.scan_summary,
        "scan_duration_ms": result.scan_duration_ms,
        "lines_analyzed": result.lines_analyzed,
        "languages_detected": result.languages_detected
    }

# Example usage and testing
if __name__ == "__main__":
    test_code = """
import pickle
import os

def get_user_data(user_id):
    # SQL Injection vulnerability
    query = "SELECT * FROM users WHERE id = " + user_id
    
    # Command injection
    os.system("ping " + user_id)
    
    # Hardcoded credentials
    password = "supersecret123"
    api_key = "sk-1234567890abcdef"
    
    # Insecure deserialization
    data = pickle.loads(user_input)
    
    # XSS vulnerability
    return "<div>" + user_id + "</div>"
"""
    
    result = analyze_code(test_code, "test.py")
    print(json.dumps(result, indent=2))
    
    # Generate markdown report
    analyzer = SecurityAnalyzer(test_code, "test.py")
    print(analyzer.generate_report('markdown'))