"""Trusted-proxy handling for production hosting."""
import ipaddress

from werkzeug.middleware.proxy_fix import ProxyFix


class ClientIPMiddleware:
    """Set REMOTE_ADDR from a header the host's edge always overwrites.

    X-Forwarded-For is not used for the address: the host appends to whatever the client sent,
    so a visitor could fake it and dodge the rate limits. If the header is missing or malformed
    the proxy address is kept, which makes limits stricter, never looser.
    """

    def __init__(self, wsgi_app, header):
        self.wsgi_app = wsgi_app
        self.key = "HTTP_" + header.upper().replace("-", "_")

    def __call__(self, environ, start_response):
        try:
            environ["REMOTE_ADDR"] = str(ipaddress.ip_address(environ.get(self.key, "").strip()))
        except ValueError:
            pass
        return self.wsgi_app(environ, start_response)


def trust_proxy(app):
    # x_proto: lets Flask know the visitor used HTTPS.
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=0, x_proto=1, x_host=0, x_port=0, x_prefix=0)
    app.wsgi_app = ClientIPMiddleware(app.wsgi_app, app.config["CLIENT_IP_HEADER"])
