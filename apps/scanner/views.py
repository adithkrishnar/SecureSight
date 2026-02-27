from django.shortcuts import render, get_object_or_404
from django.contrib.auth.decorators import login_required
from django.http import JsonResponse
from django.db.models import Count, Q
from django.utils import timezone
from .forms import CodeForm
from .models import CodeSubmission, ScanStatistics, SavedReport
from .rule_engine import analyze_code
from collections import Counter
import json


def home(request):
    """Home page view"""
    return render(request, 'scanner/index.html')


@login_required
def scan_code(request):
    """Handle code scanning and submission"""
    if request.method == 'POST':
        form = CodeForm(request.POST)
        if form.is_valid():
            code = form.cleaned_data['code']
            language = form.cleaned_data['language']

            # Run rule engine
            result_data = analyze_code(code)

            overall_severity = result_data["overall_severity"]
            issues = result_data["issues"]

            # Calculate severity counts
            severity_counts = {
                'critical': 0,
                'high': 0,
                'medium': 0,
                'low': 0,
                'info': 0,
                'total': len(issues)
            }
            
            # Count issues by severity
            for issue in issues:
                severity = issue.get('severity', '').lower()
                if severity in severity_counts:
                    severity_counts[severity] += 1
            
            # Calculate percentages for distribution bar
            total = severity_counts['total']
            if total > 0:
                severity_counts['critical_percent'] = (severity_counts['critical'] / total) * 100
                severity_counts['high_percent'] = (severity_counts['high'] / total) * 100
                severity_counts['medium_percent'] = (severity_counts['medium'] / total) * 100
                severity_counts['low_percent'] = (severity_counts['low'] / total) * 100
            else:
                severity_counts['critical_percent'] = 0
                severity_counts['high_percent'] = 0
                severity_counts['medium_percent'] = 0
                severity_counts['low_percent'] = 0

            # Build detailed report string for database storage
            if issues:
                result_text = f"Overall Risk: {overall_severity}\n"
                result_text += f"Summary: Critical={severity_counts['critical']}, High={severity_counts['high']}, Medium={severity_counts['medium']}, Low={severity_counts['low']}\n\n"

                for i, issue in enumerate(issues, start=1):
                    # Add line number if available
                    line_info = f" (Line {issue.get('line_number')})" if issue.get('line_number') else ""
                    
                    result_text += (
                        f"Issue {i}{line_info}: {issue['title']} ({issue['severity']})\n"
                        f"Description: {issue['description']}\n"
                        f"Impact: {issue['impact']}\n"
                        f"Fix: {issue['fix']}\n\n"
                    )
            else:
                result_text = "No vulnerabilities detected."

            # Save report to database with new fields
            submission = CodeSubmission.objects.create(
                user=request.user,
                code=code,
                language=language,
                result=result_text,
                overall_severity=overall_severity,
                lines_analyzed=len(code.split('\n')),
                scan_duration_ms=result_data.get('scan_duration_ms', 345),
                issues_json=issues,
                summary_json=severity_counts,
                ip_address=request.META.get('REMOTE_ADDR'),
                user_agent=request.META.get('HTTP_USER_AGENT', '')
            )

            # Update scan statistics (async in production)
            _update_scan_statistics(submission)

            # Send structured data to template
            return render(request, 'scanner/result.html', {
                'overall': overall_severity,
                'issues': issues,
                'summary': severity_counts,
                'lines_analyzed': submission.lines_analyzed,
                'scan_duration_ms': submission.scan_duration_ms,
                'scan_id': f"SCN-{submission.id:04d}",
                'submission': submission
            })
    else:
        form = CodeForm()

    return render(request, 'scanner/submit.html', {'form': form})


@login_required
def history(request):
    """View scan history"""
    submissions = CodeSubmission.objects.filter(
        user=request.user
    ).order_by('-created_at')

    # Calculate total vulnerabilities
    total_vulnerabilities = 0
    for sub in submissions:
        total_vulnerabilities += sub.issues_count

    return render(request, 'scanner/history.html', {
        'submissions': submissions,
        'total_vulnerabilities': total_vulnerabilities,
        'total_scans': submissions.count()
    })


@login_required
def integrations(request):
    """View integrations page"""
    return render(request, 'scanner/integrations.html')


@login_required
def reports(request):
    """View reports dashboard"""
    submissions = CodeSubmission.objects.filter(
        user=request.user
    ).order_by('-created_at')

    # Get statistics for charts
    last_7_days = timezone.now() - timezone.timedelta(days=7)
    recent_scans = submissions.filter(created_at__gte=last_7_days)
    
    # Severity distribution for last 7 days
    severity_distribution = {
        'critical': recent_scans.filter(overall_severity='critical').count(),
        'high': recent_scans.filter(overall_severity='high').count(),
        'medium': recent_scans.filter(overall_severity='medium').count(),
        'low': recent_scans.filter(overall_severity='low').count(),
    }
    
    # Language distribution
    language_distribution = {}
    for sub in recent_scans:
        lang = sub.language
        language_distribution[lang] = language_distribution.get(lang, 0) + 1

    return render(request, 'scanner/reports.html', {
        'submissions': submissions,
        'severity_distribution': severity_distribution,
        'language_distribution': language_distribution,
        'recent_scans_count': recent_scans.count()
    })


@login_required
def report_detail(request, submission_id):
    """View detailed report for a specific scan"""
    submission = get_object_or_404(CodeSubmission, id=submission_id, user=request.user)
    
    return render(request, 'scanner/report_detail.html', {
        'submission': submission,
        'issues': submission.issues_json,
        'summary': submission.summary_json
    })


@login_required
def download_report(request, submission_id):
    """Download report as JSON"""
    submission = get_object_or_404(CodeSubmission, id=submission_id, user=request.user)
    
    return JsonResponse(submission.to_json(), safe=False)


@login_required
def save_report(request, submission_id):
    """Save/bookmark a report"""
    submission = get_object_or_404(CodeSubmission, id=submission_id, user=request.user)
    
    saved, created = SavedReport.objects.get_or_create(
        user=request.user,
        submission=submission,
        defaults={'notes': request.POST.get('notes', '')}
    )
    
    if request.headers.get('X-Requested-With') == 'XMLHttpRequest':
        return JsonResponse({
            'saved': created,
            'message': 'Report saved successfully' if created else 'Report already saved'
        })
    
    return redirect('reports')


@login_required
def dashboard(request):
    """Main dashboard with overview statistics"""
    user = request.user
    
    # Get user's scans
    total_scans = CodeSubmission.objects.filter(user=user).count()
    
    # Get scans by severity
    severity_counts = CodeSubmission.objects.filter(user=user).values('overall_severity').annotate(
        count=Count('overall_severity')
    )
    
    # Get recent activity
    recent_scans = CodeSubmission.objects.filter(user=user).order_by('-created_at')[:5]
    
    # Calculate average scan duration
    avg_duration = CodeSubmission.objects.filter(user=user).aggregate(
        avg=models.Avg('scan_duration_ms')
    )['avg'] or 0
    
    # Get saved reports count
    saved_count = SavedReport.objects.filter(user=user).count()
    
    context = {
        'total_scans': total_scans,
        'severity_counts': severity_counts,
        'recent_scans': recent_scans,
        'avg_duration': round(avg_duration, 2),
        'saved_count': saved_count,
    }
    
    return render(request, 'scanner/dashboard.html', context)


@login_required
def delete_report(request, submission_id):
    """Delete a scan report"""
    submission = get_object_or_404(CodeSubmission, id=submission_id, user=request.user)
    
    if request.method == 'POST':
        submission.delete()
        
        if request.headers.get('X-Requested-With') == 'XMLHttpRequest':
            return JsonResponse({'deleted': True, 'message': 'Report deleted successfully'})
        
        return redirect('history')
    
    return render(request, 'scanner/confirm_delete.html', {'submission': submission})


@login_required
def compare_reports(request):
    """Compare multiple scan reports"""
    report_ids = request.GET.getlist('ids')
    
    if not report_ids:
        return redirect('history')
    
    submissions = CodeSubmission.objects.filter(
        id__in=report_ids,
        user=request.user
    ).order_by('-created_at')
    
    return render(request, 'scanner/compare.html', {
        'submissions': submissions
    })


@login_required
def api_reports(request):
    """API endpoint for reports"""
    user = request.user
    
    # Get query parameters
    limit = int(request.GET.get('limit', 10))
    offset = int(request.GET.get('offset', 0))
    severity = request.GET.get('severity')
    language = request.GET.get('language')
    
    # Build queryset
    queryset = CodeSubmission.objects.filter(user=user)
    
    if severity:
        queryset = queryset.filter(overall_severity=severity)
    
    if language:
        queryset = queryset.filter(language=language)
    
    # Get total count
    total = queryset.count()
    
    # Get paginated results
    submissions = queryset.order_by('-created_at')[offset:offset+limit]
    
    # Serialize data
    results = [sub.to_json() for sub in submissions]
    
    return JsonResponse({
        'total': total,
        'offset': offset,
        'limit': limit,
        'results': results
    })


# Helper functions
def _update_scan_statistics(submission):
    """Update daily scan statistics"""
    today = timezone.now().date()
    stats, created = ScanStatistics.objects.get_or_create(date=today)
    
    stats.total_scans += 1
    
    # Update severity counts
    if submission.overall_severity == 'critical':
        stats.critical_scans += 1
    elif submission.overall_severity == 'high':
        stats.high_scans += 1
    elif submission.overall_severity == 'medium':
        stats.medium_scans += 1
    elif submission.overall_severity == 'low':
        stats.low_scans += 1
    
    # Update language counts
    if submission.language == 'python':
        stats.python_scans += 1
    elif submission.language == 'javascript':
        stats.javascript_scans += 1
    elif submission.language == 'java':
        stats.java_scans += 1
    elif submission.language == 'go':
        stats.go_scans += 1
    
    stats.save()


def _get_severity_color(severity):
    """Helper to get color for severity"""
    colors = {
        'critical': '#ff9b9b',
        'high': '#ff7b72',
        'medium': '#f7b731',
        'low': '#7ee081',
        'info': '#5898ff'
    }
    return colors.get(severity.lower(), '#5898ff')


def _get_language_icon(language):
    """Helper to get icon for language"""
    icons = {
        'python': 'fa-python',
        'javascript': 'fa-js',
        'java': 'fa-java',
        'go': 'fa-golang',
        'ruby': 'fa-ruby',
        'php': 'fa-php',
    }
    return icons.get(language.lower(), 'fa-code')


@login_required
def history(request):
    """View scan history"""
    submissions = CodeSubmission.objects.filter(
        user=request.user
    ).order_by('-created_at')

    # Calculate total vulnerabilities
    total_issues = 0
    for sub in submissions:
        total_issues += sub.issues_count

    return render(request, 'scanner/history.html', {
        'submissions': submissions,
        'total_issues': total_issues
    })