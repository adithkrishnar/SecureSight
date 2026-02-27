from django.urls import path
from . import views

urlpatterns = [
    path('', views.home, name='home'),
    path('scan/', views.scan_code, name='scan'),
    path('history/', views.history, name='history'),
    path('integrations/', views.integrations, name='integrations'),
    path('reports/', views.reports, name='reports'),
    path('reports/<int:submission_id>/', views.report_detail, name='report_detail'),
    path('reports/<int:submission_id>/download/', views.download_report, name='download_report'),
    path('reports/<int:submission_id>/save/', views.save_report, name='save_report'),
    path('reports/<int:submission_id>/delete/', views.delete_report, name='delete_report'),
    path('dashboard/', views.dashboard, name='dashboard'),
    path('compare/', views.compare_reports, name='compare_reports'),
    path('api/reports/', views.api_reports, name='api_reports'),
]