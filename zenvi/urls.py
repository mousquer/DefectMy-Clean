from django.urls import path

from . import calendar_views, connection_views, repository_views, view_as, views

app_name = "zenvi"
urlpatterns = [
    path("", views.dashboard, name="dashboard"),
    path("conexoes/", connection_views.connections, name="connections"),
    path("conexoes/status/", connection_views.connection_status, name="connection_status"),
    path("conexoes/nova/<slug:provider>/", connection_views.connection_edit, name="connection_add"),
    path("conexoes/<int:connection_id>/", connection_views.connection_edit, name="connection_edit"),
    path("conexoes/<int:connection_id>/testar-chat/", connection_views.connection_chat_test, name="connection_chat_test"),
    path("conexoes/<int:connection_id>/sincronizar/", connection_views.connection_sync, name="connection_sync"),
    path("conexoes/fontes/<slug:source>/", connection_views.report_source, name="report_source"),
    path("conexoes/<int:connection_id>/fontes/<slug:source>/", connection_views.report_source, name="connection_source"),
    path("ver-como/", view_as.start, name="view_as"),
    path("ver-como/sair/", view_as.stop, name="view_as_stop"),
    path("calendario/", calendar_views.calendar_view, name="calendar"),
    path("avaliacoes/", calendar_views.assessments, name="assessments"),
    path("avaliacoes/nova/", calendar_views.new_assessment, name="assessment_new"),
    path("vulnerabilidades/<int:finding_id>/plano/", calendar_views.action_plan, name="plan_create"),
    path("planos/<int:plan_id>/", calendar_views.action_plan, name="plan"),
    path("avisos/", calendar_views.alert_rules, name="alert_rules"),
    path("avisos/nova/", calendar_views.alert_rule_edit, name="alert_rule_add"),
    path("avisos/<int:rule_id>/editar/", calendar_views.alert_rule_edit, name="alert_rule_edit"),
    path("avisos/<int:rule_id>/previa/", calendar_views.alert_preview, name="alert_preview"),
    path("repositorios/", views.inventory, name="inventory"),
    path("repositorios/busca/", repository_views.code_search_view, name="code_search"),
    path("repositorios/vazamentos/", repository_views.leaks, name="leaks"),
    path("vulnerabilidades/<int:finding_id>/", views.finding_detail, name="finding"),
    path("dashboard/salvar/", views.save_dashboard, name="save"),
    path("dashboard/<int:dashboard_id>/remover/", views.delete_dashboard, name="delete"),
    path("dashboard/excel/", views.export_dashboard, name="export"),
    path("dashboard/resumo/", views.executive_summary, name="summary"),
    path("importar/<int:feed_id>/", views.upload_report, name="upload"),
    path("importar/vinculos/", views.upload_references, name="references"),
]
