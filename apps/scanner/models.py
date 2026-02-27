from django.db import models
from django.contrib.auth.models import User
from django.utils import timezone
import json
import re

class CodeSubmission(models.Model):
    # Language choices for better validation
    LANGUAGE_CHOICES = [
        ('python', 'Python'),
        ('javascript', 'JavaScript'),
        ('java', 'Java'),
        ('go', 'Go'),
        ('ruby', 'Ruby'),
        ('php', 'PHP'),
        ('rust', 'Rust'),
        ('csharp', 'C#'),
        ('cpp', 'C++'),
        ('dockerfile', 'Dockerfile'),
        ('json', 'JSON'),
        ('yaml', 'YAML'),
        ('other', 'Other'),
    ]
    
    # Severity choices for the overall risk
    SEVERITY_CHOICES = [
        ('critical', 'Critical'),
        ('high', 'High'),
        ('medium', 'Medium'),
        ('low', 'Low'),
        ('info', 'Info'),
    ]

    # Core fields
    user = models.ForeignKey(User, on_delete=models.CASCADE, related_name='code_submissions')
    code = models.TextField()
    language = models.CharField(max_length=20, choices=LANGUAGE_CHOICES)
    result = models.TextField()
    created_at = models.DateTimeField(auto_now_add=True)
    
    # New fields for enhanced reporting
    overall_severity = models.CharField(max_length=10, choices=SEVERITY_CHOICES, default='low')
    scan_duration_ms = models.IntegerField(default=0, help_text='Scan duration in milliseconds')
    lines_analyzed = models.IntegerField(default=0)
    
    # JSON fields for structured data
    issues_json = models.JSONField(default=list, blank=True, help_text='Structured issues data')
    summary_json = models.JSONField(default=dict, blank=True, help_text='Scan summary statistics')
    
    # Metadata
    scan_version = models.CharField(max_length=10, default='1.0.0')
    ip_address = models.GenericIPAddressField(null=True, blank=True)
    user_agent = models.TextField(blank=True)
    
    class Meta:
        ordering = ['-created_at']
        indexes = [
            models.Index(fields=['user', '-created_at']),
            models.Index(fields=['overall_severity']),
            models.Index(fields=['language']),
        ]

    def __str__(self):
        return f"{self.user.username} - {self.language} - {self.created_at.strftime('%Y-%m-%d %H:%M')}"

    def save(self, *args, **kwargs):
        # Auto-calculate lines analyzed if not set
        if not self.lines_analyzed and self.code:
            self.lines_analyzed = len(self.code.split('\n'))
        
        # Parse result text to extract issues if issues_json is empty
        if not self.issues_json and self.result:
            self._parse_result_to_json()
        
        super().save(*args, **kwargs)

    def _parse_result_to_json(self):
        """Parse the result text to extract structured issues data"""
        issues = []
        summary = {
            'critical': 0,
            'high': 0,
            'medium': 0,
            'low': 0,
            'info': 0,
            'total': 0
        }
        
        # Simple parsing logic - customize based on your result format
        lines = self.result.split('\n')
        current_issue = {}
        
        for line in lines:
            line = line.strip()
            
            # Check for issue patterns
            if line.startswith('Issue '):
                if current_issue:
                    issues.append(current_issue)
                current_issue = {'title': line}
            elif 'Severity:' in line:
                severity = line.split('Severity:')[-1].strip().lower()
                current_issue['severity'] = severity
                if severity in summary:
                    summary[severity] += 1
            elif 'Description:' in line:
                current_issue['description'] = line.replace('Description:', '').strip()
            elif 'Impact:' in line:
                current_issue['impact'] = line.replace('Impact:', '').strip()
            elif 'Fix:' in line:
                current_issue['fix'] = line.replace('Fix:', '').strip()
            elif 'Line' in line and ':' in line:
                # Try to extract line number
                match = re.search(r'Line (\d+)', line)
                if match:
                    current_issue['line_number'] = int(match.group(1))
        
        # Add last issue
        if current_issue:
            issues.append(current_issue)
        
        summary['total'] = len(issues)
        
        self.issues_json = issues
        self.summary_json = summary

    # Property methods for template access
    @property
    def critical_count(self):
        return self.summary_json.get('critical', 0)
    
    @property
    def high_count(self):
        return self.summary_json.get('high', 0)
    
    @property
    def medium_count(self):
        return self.summary_json.get('medium', 0)
    
    @property
    def low_count(self):
        return self.summary_json.get('low', 0)
    
    @property
    def info_count(self):
        return self.summary_json.get('info', 0)
    
    @property
    def issues_count(self):
        return self.summary_json.get('total', len(self.issues_json))
    
    @property
    def issues_preview(self):
        """Return first 3 issues for preview"""
        if self.issues_json:
            return self.issues_json[:3]
        return []
    
    @property
    def formatted_date(self):
        """Return formatted date for display"""
        return self.created_at.strftime('%b %d, %Y %H:%M')
    
    @property
    def short_date(self):
        """Return short date format"""
        return self.created_at.strftime('%Y-%m-%d')
    
    @property
    def time_ago(self):
        """Return human readable time difference"""
        delta = timezone.now() - self.created_at
        
        if delta.days > 365:
            years = delta.days // 365
            return f"{years} year{'s' if years != 1 else ''} ago"
        elif delta.days > 30:
            months = delta.days // 30
            return f"{months} month{'s' if months != 1 else ''} ago"
        elif delta.days > 0:
            return f"{delta.days} day{'s' if delta.days != 1 else ''} ago"
        elif delta.seconds > 3600:
            hours = delta.seconds // 3600
            return f"{hours} hour{'s' if hours != 1 else ''} ago"
        elif delta.seconds > 60:
            minutes = delta.seconds // 60
            return f"{minutes} minute{'s' if minutes != 1 else ''} ago"
        else:
            return f"{delta.seconds} second{'s' if delta.seconds != 1 else ''} ago"
    
    @property
    def severity_color(self):
        """Return color code for severity"""
        colors = {
            'critical': '#ff9b9b',
            'high': '#ff7b72',
            'medium': '#f7b731',
            'low': '#7ee081',
            'info': '#5898ff'
        }
        return colors.get(self.overall_severity, '#5898ff')
    
    @property
    def severity_icon(self):
        """Return icon for severity"""
        icons = {
            'critical': 'fa-skull-crossbones',
            'high': 'fa-bolt',
            'medium': 'fa-exclamation',
            'low': 'fa-info-circle',
            'info': 'fa-circle-info'
        }
        return icons.get(self.overall_severity, 'fa-shield')
    
    @property
    def language_icon(self):
        """Return Font Awesome icon for language"""
        icons = {
            'python': 'fa-python',
            'javascript': 'fa-js',
            'java': 'fa-java',
            'go': 'fa-golang',
            'ruby': 'fa-ruby',
            'php': 'fa-php',
            'rust': 'fa-rust',
            'csharp': 'fa-csharp',
            'cpp': 'fa-cplusplus',
            'dockerfile': 'fa-container-storage',
            'json': 'fa-brackets-curly',
            'yaml': 'fa-file-lines',
        }
        return icons.get(self.language, 'fa-code')
    
    @property
    def language_color(self):
        """Return brand color for language"""
        colors = {
            'python': '#5898ff',
            'javascript': '#f7b731',
            'java': '#ff7b72',
            'go': '#7ee081',
            'ruby': '#ff9b9b',
            'php': '#b87cff',
            'rust': '#ff9b9b',
            'csharp': '#9b6bff',
            'cpp': '#6b8cff',
            'dockerfile': '#2496ED',
            'json': '#f7b731',
            'yaml': '#ff7b72',
        }
        return colors.get(self.language, '#5898ff')

    def get_scan_summary(self):
        """Return complete scan summary for templates"""
        return {
            'id': self.id,
            'language': self.language,
            'language_icon': self.language_icon,
            'language_color': self.language_color,
            'created_at': self.created_at,
            'formatted_date': self.formatted_date,
            'short_date': self.short_date,
            'time_ago': self.time_ago,
            'overall_severity': self.overall_severity,
            'severity_color': self.severity_color,
            'severity_icon': self.severity_icon,
            'lines_analyzed': self.lines_analyzed,
            'scan_duration_ms': self.scan_duration_ms,
            'critical_count': self.critical_count,
            'high_count': self.high_count,
            'medium_count': self.medium_count,
            'low_count': self.low_count,
            'info_count': self.info_count,
            'issues_count': self.issues_count,
            'issues_preview': self.issues_preview,
            'scan_version': self.scan_version
        }

    def to_json(self):
        """Convert submission to JSON for API responses"""
        return {
            'id': self.id,
            'user': self.user.username,
            'language': self.language,
            'created_at': self.created_at.isoformat(),
            'overall_severity': self.overall_severity,
            'lines_analyzed': self.lines_analyzed,
            'scan_duration_ms': self.scan_duration_ms,
            'summary': self.summary_json,
            'issues': self.issues_json,
            'scan_version': self.scan_version
        }


class ScanStatistics(models.Model):
    """Model for aggregated scan statistics"""
    date = models.DateField(auto_now_add=True)
    total_scans = models.IntegerField(default=0)
    critical_scans = models.IntegerField(default=0)
    high_scans = models.IntegerField(default=0)
    medium_scans = models.IntegerField(default=0)
    low_scans = models.IntegerField(default=0)
    
    # Language breakdown
    python_scans = models.IntegerField(default=0)
    javascript_scans = models.IntegerField(default=0)
    java_scans = models.IntegerField(default=0)
    go_scans = models.IntegerField(default=0)
    
    class Meta:
        verbose_name_plural = "Scan statistics"
        ordering = ['-date']

    def __str__(self):
        return f"Statistics for {self.date}"


class SavedReport(models.Model):
    """Model for users to save/bookmark important reports"""
    user = models.ForeignKey(User, on_delete=models.CASCADE, related_name='saved_reports')
    submission = models.ForeignKey(CodeSubmission, on_delete=models.CASCADE)
    notes = models.TextField(blank=True)
    saved_at = models.DateTimeField(auto_now_add=True)
    
    class Meta:
        unique_together = ['user', 'submission']
        ordering = ['-saved_at']

    def __str__(self):
        return f"{self.user.username} saved {self.submission.id}"