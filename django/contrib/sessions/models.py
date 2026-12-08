from django.contrib.sessions.base_session import AbstractBaseSession, BaseSessionManager
from django.db import models
from django.utils.translation import gettext_lazy as _


class SessionManager(BaseSessionManager):
    use_in_migrations = True


class RetiredSession(models.Model):
    """
    A session key that cycle_key() replaced.

    The row keeps the generation that was retired and the key that replaced
    it, so a read of the old key can name the live one instead of mistaking
    the old key for an unknown or freshly expired session. Rows are kept until
    the retired session would have expired on its own, or until its
    replacement is gone and its generation has expired.
    """

    session_key = models.CharField(_("session key"), max_length=40, primary_key=True)
    generation = models.PositiveIntegerField(_("generation"), default=0)
    replaced_by = models.CharField(_("replaced by"), max_length=40, blank=True)
    rotation_token = models.CharField(
        _("rotation token"), max_length=64, blank=True, db_index=True
    )
    expire_date = models.DateTimeField(_("expire date"), db_index=True)

    class Meta:
        db_table = "django_session_retired"
        verbose_name = _("retired session")
        verbose_name_plural = _("retired sessions")

    def __str__(self):
        return self.session_key


class Session(AbstractBaseSession):
    """
    Django provides full support for anonymous sessions. The session
    framework lets you store and retrieve arbitrary data on a
    per-site-visitor basis. It stores data on the server side and
    abstracts the sending and receiving of cookies. Cookies contain a
    session ID -- not the data itself.

    The Django sessions framework is entirely cookie-based. It does
    not fall back to putting session IDs in URLs. This is an intentional
    design decision. Not only does that behavior make URLs ugly, it makes
    your site vulnerable to session-ID theft via the "Referer" header.

    For complete documentation on using Sessions in your code, consult
    the sessions documentation that is shipped with Django (also available
    on the Django web site).
    """

    objects = SessionManager()

    @classmethod
    def get_session_store_class(cls):
        from django.contrib.sessions.backends.db import SessionStore

        return SessionStore

    @classmethod
    def get_retired_class(cls):
        return RetiredSession

    class Meta(AbstractBaseSession.Meta):
        db_table = "django_session"
