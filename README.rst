This is the FreeRADIUS plugin to run with privacyIDEA.

Forwarding request attributes
=============================

The optional ``[RequestHeaders]`` section in ``rlm_perl.ini`` maps HTTP header
names to attributes of the current RADIUS request::

    [RequestHeaders]
    X-Application = NAS-Identifier
    X-RADIUS-Called-Station-Id = Called-Station-Id

For a request containing ``NAS-Identifier = Corporate-VPN``, the plugin adds
``X-Application: Corporate-VPN`` to its HTTP POST to privacyIDEA. It forwards only
the configured attributes. Without this section, it adds no custom headers.
The section applies to all requests handled by that plugin instance; separate
instances can use different configuration files through ``configfile``.

Missing attributes are omitted. Only single-valued, printable US-ASCII values
(bytes 0x20 through 0x7e) are supported. Undefined values, repeated attributes
represented as arrays, control characters and non-ASCII values are omitted and
logged without the attribute value. The plugin does not join or encode them.
Normalise such attributes in FreeRADIUS before forwarding them.

Header names must be valid HTTP field names. ``Authorization``, ``Connection``,
``Content-Length``, ``Content-Type``, ``Cookie``, ``Host``, ``Proxy-Authorization``,
``Transfer-Encoding`` and ``User-Agent`` are reserved and cannot be set by this
mapping. Their names are checked case-insensitively, including underscore aliases
that the HTTP library normalises to hyphens, such as ``User_Agent``. Invalid or reserved names
are ignored and logged. The existing POST parameters and User-Agent remain
under the plugin's control. In particular, User-Agent remains ``FreeRADIUS``
for privacyIDEA client identification.

``[RequestHeaders]`` handles the outgoing HTTP request. The existing ``[Mapping]``
and ``[Attribute ...]`` sections handle the response from privacyIDEA and populate
the RADIUS reply.

Use only metadata intended for the destination. Do not map passwords, secrets,
or raw authentication exchanges. Select a suitable ``NAS-Identifier`` or derive
a display name from the authenticated RADIUS client's configuration. A NAS-supplied
label alone does not establish the identity of a service.

PUSH notification example
=========================

An enabled configuration is included in ``config/rlm_perl-push-headers.ini``::

    [Default]
    URL = https://privacyidea.example.org/validate/check
    SSL_CHECK = true
    TIMEOUT = 35

    [RequestHeaders]
    X-Application = NAS-Identifier
    X-RADIUS-Called-Station-Id = Called-Station-Id

On a privacyIDEA server with the ``request_headers`` PUSH template feature,
configure the authentication policy ``push_text_on_mobile`` as::

    Confirm login to {request_headers[X-Application]}

With ``NAS-Identifier = Corporate-VPN``, the PUSH question becomes
``Confirm login to Corporate-VPN``. This is the notification text sent to the
push gateway, including an HTTP gateway's structured message payload. It does
not change the device registration token or the notification recipient.

The server-side template feature is proposed in
`privacyidea/privacyidea#6374 <https://github.com/privacyidea/privacyidea/issues/6374>`_.
Sending the headers does not make them available to PUSH templates on server
versions that lack this feature. With that feature, the rendered question is
stored when the challenge is triggered, so the attributes need not be repeated
when the smartphone polls or the NAS continues with ``State``.

For single-request PUSH authentication, set the privacyIDEA authentication
policy ``push_wait`` to the desired number of seconds. For example, a 30-second
wait requires a longer plugin HTTP timeout, such as the 35 seconds above, and
suitable timeouts on the NAS and any HTTP intermediaries. ``TIMEOUT`` alone
does not enable ``push_wait``.

Without ``push_wait``, the Perl plugin returns an ``Access-Challenge`` with
``State``. The NAS must send a continuation request carrying that ``State`` after
the smartphone confirms. The plugin does not poll for confirmation itself.
Forwarding headers does not change this exchange.

Tests
=====

With the dependencies in ``cpanfile`` installed, run::

    perl t/request_headers.t

The tests load the actual plugin and use its real configuration parser and HTTP
request builder. HTTP responses are mocked; no live privacyIDEA or FreeRADIUS
server is required.
