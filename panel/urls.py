from functools import partial

from django.urls import path

from . import key_views
from . import views as v

urlpatterns = [
    path("healthz/", v.health),
    path("login/", v.login, name="login"),
    path("logout/", v.logout, name="logout"),
    path("", v.home, name="home"),
    path("hosts/", v.hosts, name="hosts"),
    path("hosts/new/", v.edit_host, name="host_new"),
    path("keys/", key_views.keys, name="keys"),
    path("keys/create/", key_views.key_info, {"create": True}, name="key_create"),
    path("keys/public/", key_views.key_info, {"create": False}, name="key_public"),
    path("hosts/command/", key_views.install_command, name="host_command"),
    path("hosts/identity/", key_views.host_identity, name="host_identity"),
    path("hosts/<str:pk>/edit/", v.edit_host, name="host_edit"),
    path("hosts/<str:pk>/<str:action>/", v.host_action, name="host_action"),
    path("models/", v.models, name="models"),
    path("models/new/", v.edit_profile, name="model_new"),
    path("models/discover/", v.discover_models, name="model_discover"),
    path("models/<str:pk>/discover/", v.discover_models, name="model_refresh"),
    path("models/<str:pk>/edit/", v.edit_profile, name="model_edit"),
    path("models/<str:pk>/<str:action>/", v.model_action, name="model_action"),
    path("diagnose/", v.diagnose, name="diagnose"),
    path("history/", v.history, name="history"),
    path("sessions/<str:pk>/", v.session, name="session"),
    path("sessions/<str:pk>/status/", v.session, {"fragment": True}, name="status"),
    path("sessions/<str:pk>/reply/", v.reply, name="reply"),
    path("sessions/<str:pk>/clear/", v.clear, name="clear"),
    path("sessions/<str:pk>/report/", v.report, name="report"),
    path("runs/<str:pk>/cancel/", v.cancel, name="cancel"),
    path("audit/", v.audit, name="audit"),
    path("settings/", v.settings, name="settings"),
]
handler404 = partial(v.error_page, status=404)
handler403 = partial(v.error_page, status=403)
handler500 = v.error_page
