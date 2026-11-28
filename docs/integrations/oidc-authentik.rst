Single sign-on and provisioning with authentik
==============================================

This guide connects Mailu to `authentik <https://goauthentik.io>`_ so that:

* users sign in to the Mailu admin interface and webmail with their authentik
  account (OpenID Connect);
* mail clients that support OAuth2, such as Thunderbird, sign in to IMAP,
  SMTP, POP3 and ManageSieve through authentik, including any multi-factor
  authentication that authentik enforces;
* authentik creates, updates and disables Mailu mailboxes, and keeps
  alias-backed groups in step with authentik groups (SCIM).

How the pieces fit together
---------------------------

.. code-block:: text

   Browser login       Mailu /sso/login ──e-mail address in an SSO domain──▶ authentik
                       ◀── authorization code ── /sso/oidc/callback ── Mailu session

   Mail client (OAuth) client ──▶ Mailu /admin/oauth2/authorize ──(not signed in)──▶ /sso/login
                       ──▶ authentik login (+MFA) ──▶ back to the Mailu consent screen
                       ◀── Mailu access + refresh token ── IMAP/SMTP use XOAUTH2/OAUTHBEARER

   Provisioning        authentik SCIM provider ──Bearer SCIM_TOKEN─▶ Mailu /api/scim/v2

authentik is the identity provider for browser sign-in only. Mailu remains the
OAuth2 authorization server for mail protocols: mail clients receive tokens
issued by Mailu, not by authentik, and Dovecot and Postfix validate those
tokens against Mailu. authentik is involved because the user has to sign in to
Mailu, through authentik, before approving the mail app.

Mailboxes created over SCIM get a random password that nobody knows. Users of
those mailboxes therefore connect mail clients either with OAuth2 or with an
application token that they create in the Mailu web interface after signing in
through authentik.

Before you start
----------------

* Mailu and authentik must both be served over HTTPS.
* Every mail domain that authentik will provision must already exist in Mailu.
  Neither SCIM nor OIDC creates domains.
* Decide on one source of mailboxes. When SCIM provisions users, leave
  ``OIDC_CREATE_USER=false`` so that a browser login can never create a mailbox
  that authentik's SCIM provider does not know about.
* Make sure that each authentik user's email address is the full Mailu mailbox
  address, for example ``alice@example.com``. Mailu matches users on that
  address for both OIDC and SCIM.

In the examples below, Mailu is at ``https://mail.example.com`` and authentik
is at ``https://auth.example.com``.

Part 1: browser sign-in with OpenID Connect
-------------------------------------------

1.1 Email scope mapping in authentik
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Mailu requires the ``email_verified`` claim to be ``true``
(``OIDC_REQUIRE_EMAIL_VERIFIED=true``). authentik's built-in
*authentik default OAuth Mapping: OpenID 'email'* always returns
``"email_verified": False``, so every login would be rejected.

In authentik, go to *Customization* → *Property Mappings* → *Create* →
*Scope Mapping*:

* Name: ``Mailu: email (verified)``
* Scope name: ``email``
* Expression:

  .. code-block:: python

     return {
         "email": request.user.email,
         # Only claim verification when authentik administrators control
         # every user's email address, as they do for Mailu mailboxes.
         "email_verified": request.user.email != "",
     }

Only do this when authentik administrators set users' email addresses and
users cannot change them themselves. Otherwise a user could set someone else's
address in authentik and sign in to that mailbox. In authentik, users can edit
their own email address unless you remove that field from the user settings
flow or prompt stage, so check that first.

1.2 Provider and application
~~~~~~~~~~~~~~~~~~~~~~~~~~~~

*Applications* → *Applications* → *Create with provider*:

* Application name: ``Mailu``, slug: ``mailu``.
* Provider type: *OAuth2/OpenID Provider*.
* Authorization flow: *default-provider-authorization-implicit-consent*
  (or the explicit-consent flow if you want users to confirm).
* Client type: **Confidential**.
* Redirect URIs: *Strict*, ``https://mail.example.com/sso/oidc/callback``.
  Add one entry per hostname that users browse to.
* Post logout redirect URIs: *Strict*, ``https://mail.example.com/sso/login``,
  one per hostname. When a user logs out of Mailu, Mailu also ends their
  authentik session and asks authentik to send them back here. Without this
  entry authentik ends the session but stays on its own page; with a
  different entry, authentik refuses the logout request.
* Signing key: an asymmetric key, for example *authentik Self-signed
  Certificate*. Without a signing key authentik signs ID tokens with
  ``HS256``, which Mailu rejects. Mailu accepts ``EdDSA``, ``ES256`` and
  ``RS256`` by default.
* Advanced protocol settings → Scopes: keep *openid* and *profile*, remove the
  default *email* mapping, and add ``Mailu: email (verified)``.
* Subject mode: any. Mailu uses the email claim, not ``sub``.

Copy the *Client ID* and *Client Secret*. Under *Policy / Group / User
Bindings*, bind the group of mail users, so that only they can use the
application.

**Multi-factor authentication** is performed by authentik and checked by
Mailu. Use an authentication flow that includes an *authenticator validation
stage*, either as the brand's default authentication flow or as the provider's
*Authentication flow*. authentik then puts ``amr: ["mfa"]`` in the ID token, and
Mailu refuses sign-ins without it (``OIDC_REQUIRED_AMR=mfa``, the default). This
applies to both browser sign-in and the OAuth2 authorization of mail clients.
If users sign in to authentik with a passwordless passkey instead, authentik
sends ``amr: ["user"]``; accept it with ``OIDC_REQUIRED_AMR=mfa,user``.

On that authenticator validation stage:

* *Not configured action*: **Force the user to configure an authenticator**,
  with WebAuthn and TOTP setup stages. With *Skip*, users without an
  authenticator pass without MFA and Mailu refuses them.
* *Last validation threshold*: ``seconds=0``. A higher value lets authentik
  skip the challenge for recent sign-ins, and the ID token then has no
  ``mfa``.
* *WebAuthn user verification*: **required**, so that a passkey or security
  key also checks a PIN or biometric. NCSC only treats a passkey as MFA when
  it verifies the user.
* *Device classes*: **remove SMS and email.** NCSC ranks message-based codes
  as the weakest MFA, "only likely to be appropriate when no other
  strengthening method is possible", because they can be intercepted or
  phished. Prefer WebAuthn, then authenticator-app push (Duo), then TOTP.
  Static recovery codes also count as MFA, so keep them only as a recovery
  method.

Set the flow explicitly on the provider (*Authentication flow*) or on the
brand that serves authentik's hostname, rather than relying on authentik's
fallback, so that changes to other flows cannot affect Mailu.

1.3 Mailu settings
~~~~~~~~~~~~~~~~~~

Add to ``mailu.env``:

.. code-block:: text

   OIDC_ENABLED=true
   OIDC_DISCOVERY_URL=https://auth.example.com/application/o/mailu/.well-known/openid-configuration
   OIDC_CLIENT_ID=<client id>
   OIDC_CLIENT_SECRET=<client secret>
   OIDC_REDIRECT_URI=https://mail.example.com/sso/oidc/callback
   OIDC_CREATE_USER=false
   OIDC_ALLOWED_DOMAINS=example.com
   # Require single sign-on for these domains, and keep one break-glass admin.
   OIDC_REQUIRED_DOMAINS=example.com
   OIDC_BREAK_GLASS=admin@example.com

Then recreate the admin container (``docker compose up -d admin``). The login
page now asks for the e-mail address first. Addresses in
``OIDC_REQUIRED_DOMAINS`` continue at authentik, which receives the address as
``login_hint``; other addresses continue with a password or passkey. If every
domain uses single sign-on (``OIDC_REQUIRED_DOMAINS=*``), the page goes
straight to authentik. A small *Sign in with a password or passkey* link, and
the address ``/sso/login?method=password``, open the combined password and
passkey form, for example for a break-glass administrator.

With ``OIDC_REQUIRED_DOMAINS``, mailboxes in those domains can no longer use
their Mailu password anywhere: not on the web, not for WebDAV, and not for
IMAP or SMTP. Existing password sessions end. Users sign in through authentik
or with a passkey that verifies them with a PIN or biometric, and mail apps use
OAuth2 or an authentication token. Mailboxes in ``OIDC_BREAK_GLASS`` keep their
password; alert on ``Break-glass password`` in the admin log.

Register only ``https://mail.example.com/sso/oidc/callback`` with authentik.
That page continues to ``/sso/oidc/finish`` by itself, so that the browser
sends Mailu's ``SameSite=Strict`` session cookie.

If discovery is unavailable, set the endpoints explicitly:

.. code-block:: text

   OIDC_AUTHORIZATION_ENDPOINT=https://auth.example.com/application/o/authorize/
   OIDC_TOKEN_ENDPOINT=https://auth.example.com/application/o/token/
   OIDC_USERINFO_ENDPOINT=https://auth.example.com/application/o/userinfo/
   OIDC_JWKS_URI=https://auth.example.com/application/o/mailu/jwks/

The remaining settings are described in
:ref:`openid_connect_authentication`.

Part 2: mail clients
--------------------

Nothing extra needs configuring in authentik. Mailu's OAuth2 issuer is always
enabled and is advertised through autoconfiguration (see
``/.well-known/oauth-authorization-server`` and the AutoConfig documents).

When a user adds their account in Thunderbird:

1. Thunderbird reads Mailu's AutoConfig document and selects OAuth2.
2. A browser window opens at ``https://mail.example.com/admin/oauth2/authorize``.
3. The user is not signed in to Mailu yet, so Mailu shows its login page. The
   user enters their address, continues to authentik and signs in there,
   including MFA.
4. authentik returns the user to Mailu, which resumes the authorization request
   and shows the consent screen. The user selects the protocols the app may use
   (IMAP, SMTP, POP3, SIEVE, ``offline_access``) and approves.
5. Thunderbird receives a Mailu access token and refresh token, and uses
   ``XOAUTH2`` for IMAP and SMTP from then on.

Users can review and revoke apps under *Authorized mail apps*. Changing the
mailbox password or deleting the mailbox through SCIM revokes them, and a
disabled mailbox cannot use its tokens.

For clients without OAuth2 support (most phone mail apps, scanners, scripts),
users sign in to the Mailu web interface through authentik and create an
**application token** under *Authentication tokens*. That token is used as the
password. It does not pass through authentik's MFA, so restrict it with the
token's allowed IP ranges where possible.

Tokens and OAuth2 grants record how the session that created them signed in.
For a mailbox that must use single sign-on, only those created after an
authentik sign-in (or a passkey sign-in with user verification) work. Tokens
created from a password session, through the REST API, or before the mailbox
had to use single sign-on are refused, and so are OAuth2 grants approved from
such a session. Tokens for these mailboxes must expire, after at most one
year; the token list shows the expiry date and marks tokens that can no
longer be used.

Part 3: provisioning with SCIM
------------------------------

3.1 Mailu side
~~~~~~~~~~~~~~

SCIM is served at ``https://mail.example.com/api/scim/v2`` and needs the API
to be enabled:

.. code-block:: text

   API=true
   SCIM_TOKEN=<long random value>
   # Optional: defaults to OIDC_REQUIRED_DOMAINS.
   SCIM_DOMAINS=example.com

SCIM only sees and changes mailboxes and aliases in ``SCIM_DOMAINS`` (or, if
that is unset, ``OIDC_REQUIRED_DOMAINS``). Everything else, including
break-glass accounts, is invisible to authentik, so a misconfigured provider
cannot disable or delete it.

The SCIM endpoint authenticates with ``SCIM_TOKEN``, which opens nothing
else: if authentik's copy leaks, it cannot be used on the Mailu REST API.
Generate a long random value that differs from ``API_TOKEN``, store it only
in authentik and ``mailu.env``, and rotate both together. Without
``SCIM_TOKEN``, SCIM falls back to ``API_TOKEN``, which grants full
administrator access, and Mailu logs a warning at startup.

3.2 User property mapping
~~~~~~~~~~~~~~~~~~~~~~~~~

authentik's default SCIM user mapping sends the authentik **username** as
``userName``. Mailu needs ``userName`` to be the mailbox address. Create
*Customization* → *Property Mappings* → *Create* → *SCIM Provider Mapping*:

* Name: ``Mailu: SCIM user``
* Expression:

  .. code-block:: python

     email = request.user.email.strip().lower()
     if not email:
         # Users without an address cannot have a mailbox.
         raise SkipObject
     name = request.user.name or email
     given, _, family = name.partition(" ")
     return {
         "userName": email,
         "displayName": name,
         "name": {
             "formatted": name,
             "givenName": given,
             "familyName": family or " ",
         },
         "emails": [{"value": email, "type": "work", "primary": True}],
         "active": request.user.is_active,
     }

Use this mapping **instead of** *authentik default SCIM Mapping: User*, not in
addition to it. authentik merges all selected mappings, and the default one
would overwrite or add fields.

3.3 Group property mapping
~~~~~~~~~~~~~~~~~~~~~~~~~~

A Mailu SCIM group is an alias. It needs the alias address in Mailu's group
extension, which authentik's default group mapping does not send, so Mailu
rejects it. Give each authentik group that should become an alias the
attribute ``mailu_alias`` (for example ``mailu_alias: sales@example.com``), and
create a second *SCIM Provider Mapping*:

* Name: ``Mailu: SCIM group``
* Expression:

  .. code-block:: python

     alias = (group.attributes.get("mailu_alias") or "").strip().lower()
     if not alias:
         # Only groups that name an alias address are provisioned.
         raise SkipObject
     return {
         "schemas": [
             "urn:ietf:params:scim:schemas:core:2.0:Group",
             "https://mailu.io/schemas/scim/2.0/Group",
         ],
         "displayName": group.name,
         "https://mailu.io/schemas/scim/2.0/Group": {
             "aliasAddress": alias,
         },
     }

Group members are sent by authentik itself. Mail to the alias goes to every
member's mailbox. The alias address cannot be changed later: to move a group to
a new address, delete and recreate the group.

Existing Mailu aliases are not visible to SCIM. To hand an existing alias over
to authentik, run ``flask mailu scim-group-adopt sales@example.com`` on the
admin container before authentik first syncs that group.

3.4 SCIM provider
~~~~~~~~~~~~~~~~~

*Applications* → *Providers* → *Create* → *SCIM Provider*:

* Name: ``Mailu SCIM``
* URL: ``https://mail.example.com/api/scim/v2``
* Authentication mode: *Static token*. Token: the Mailu ``SCIM_TOKEN``.
* Compatibility mode: *Default*. Mailu supports PATCH, and authentik uses it
  for group membership.
* User property mappings: only ``Mailu: SCIM user``.
* Group property mappings: only ``Mailu: SCIM group``.
* Exclude service accounts: on.
* **Discovery: off.** With discovery on, authentik reads Mailu's existing
  mailboxes and links any whose address matches one of its users, including
  users outside the application's bindings. It then deprovisions those
  out-of-scope users with a SCIM ``DELETE``, and Mailu permanently retires
  the mailbox (see 3.5). In testing, this deleted the mailbox of an authentik
  administrator who was not in the mail users group. Turn discovery on only
  after checking that every authentik user whose email matches a Mailu
  mailbox is bound to the application.
* Token: the Mailu ``SCIM_TOKEN``. authentik stores it in the provider; an
  empty token makes every request fail with *Failed to send request*.
* Verify certificates: on, with a publicly trusted certificate on Mailu.
  Turn it off only for a test instance with a self-signed certificate.
* Group filters: the groups that carry ``mailu_alias``. Without a filter,
  authentik sends every group; groups without the attribute are skipped by
  the mapping.

Then open the ``Mailu`` application and set *Backchannel providers* to
``Mailu SCIM``. The application's bindings decide which users are synced: if
no users or groups are bound, authentik syncs **all** users, so bind the mail
users group before the first sync.

authentik syncs every hour and also on each user or group change. Run a sync
from the provider page and check *Sync status* for errors.

3.5 Removing users
~~~~~~~~~~~~~~~~~~

Prefer **deactivating** users in authentik. authentik sends ``active: false``,
and Mailu disables the mailbox, which keeps its mail and blocks sign-in.

**Deleting** a user in authentik makes authentik send a SCIM ``DELETE``.
authentik also deprovisions users that are no longer assigned to the
application at the next sync; check in a test that this deactivates rather
than deletes in your authentik version before relying on it. On ``DELETE``,
Mailu disables the mailbox; revokes its sessions, application tokens, OAuth2
grants and admin rights; clears forwarding, auto-reply and the aliases it
owns; and tombstones the SCIM identity. The mail stays on disk, but the
address is reserved permanently: authentik cannot provision a mailbox with
the same address again. If that happens by mistake, an administrator must
clean up the mailbox in Mailu by hand.

Part 4: moving existing mailboxes to authentik
----------------------------------------------

This part is for a Mailu server whose mailboxes existed before single
sign-on. Move one domain at a time, starting with a small one.

Mailu never hands an existing mailbox to SCIM by itself. When authentik tries
to create a user whose address already exists, Mailu answers ``409 Address
already exists`` and changes nothing. authentik's discovery would make the
match, but it also deletes mailboxes (see 3.4), so keep it off and link the
existing mailboxes to their authentik users as described in 4.3.

4.1 Prepare
~~~~~~~~~~~

Nothing in this step changes Mailu or authentik.

* Export the configuration (``flask mailu config-export --output-file
  backup.yaml``) and list the mailboxes and aliases in the domain.
* Sort the mailboxes into people, who will sign in through authentik, and
  everything else: shared mailboxes, scanners, applications and scripts that
  send mail (see 4.5).
* Look for addresses that are both a mailbox and an alias, and resolve them
  first.
* Set up a break-glass administrator outside the domain (see *Break-glass
  administrator* below) and check that you can sign in with it.
* Make sure ``SCIM_DOMAINS`` is set explicitly. If it is unset, SCIM follows
  ``OIDC_REQUIRED_DOMAINS``, and a domain would come into the SCIM scope at the
  same moment that its passwords stop working.

4.2 Create the users in authentik
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

* Create an authentik user for each person, through the API or an import, with
  username and email set to the Mailu address. Use lower case, as Mailu does.
* Do not set or copy passwords. Send each user an enrollment or recovery link
  so that they set their own password and MFA (a passkey or an authenticator
  app).
* Do not add the users to the mail users group yet.
* For each alias that authentik should manage, create a group with the
  ``mailu_alias`` attribute (see 3.3). Then hand the alias over to SCIM with
  ``flask mailu scim-group-adopt <alias>`` on the admin container.

4.3 Link the users to their mailboxes
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

1. Turn on *Dry run* in the ``Mailu SCIM`` provider. authentik then
   calculates changes without sending them, so nothing reaches Mailu during
   this step.
2. Add the domain to ``SCIM_DOMAINS`` and restart the admin container.
3. Add the domain's users to the mail users group.
4. Link each authentik user and group to the Mailu resource with the same
   address. The script below reads the URL and token from the provider. By
   default it only reports what it would do; run it with ``APPLY=1`` to create
   the links. Run it inside the authentik worker:

   .. code-block:: bash

      docker exec -i -e DOMAIN=example.com -e MAIL_GROUP=mail-users \
          authentik-worker-1 ak shell < mailu-scim-link.py

   ``mailu-scim-link.py``:

   .. code-block:: python

      import os
      import requests
      from authentik.core.models import Group
      from authentik.providers.scim.models import SCIMProvider, SCIMProviderGroup, SCIMProviderUser

      DOMAIN = os.environ["DOMAIN"].strip().lower()
      APPLY = os.environ.get("APPLY") == "1"
      provider = SCIMProvider.objects.get(name=os.environ.get("PROVIDER", "Mailu SCIM"))
      # Use the provider's own URL, token and certificate setting.
      URL = provider.url.rstrip("/")
      HEADERS = {"Authorization": f"Bearer {provider.token}"}
      VERIFY = provider.verify_certificates
      mail_users = Group.objects.get(name=os.environ["MAIL_GROUP"])


      def mailu_id(collection, attribute, value):
          response = requests.get(f"{URL}/{collection}", headers=HEADERS, verify=VERIFY, timeout=30,
                                  params={"filter": f'{attribute} eq "{value}"'})
          response.raise_for_status()
          resources = response.json().get("Resources", [])
          return resources[0]["id"] if resources else None


      def link(model, field, obj, label, scim_id):
          existing = model.objects.filter(provider=provider, **{field: obj}).first()
          if scim_id is None:
              print(f"new      {label}: no Mailu resource, authentik will create it")
          elif existing and existing.scim_id == scim_id:
              print(f"linked   {label}")
          elif existing:
              print(f"CONFLICT {label}: linked to {existing.scim_id}, Mailu has {scim_id}")
          else:
              print(f"{'link' if APPLY else 'to link'}  {label} -> {scim_id}")
              if APPLY:
                  model.objects.create(provider=provider, scim_id=scim_id, attributes={}, **{field: obj})


      for user in mail_users.users.filter(email__iendswith="@" + DOMAIN).order_by("email"):
          link(SCIMProviderUser, "user", user, user.email, mailu_id("Users", "userName", user.email.lower()))

      for group in Group.objects.filter(attributes__mailu_alias__iendswith="@" + DOMAIN).order_by("name"):
          alias = group.attributes["mailu_alias"].strip().lower()
          response = requests.get(f"{URL}/Groups", headers=HEADERS, verify=VERIFY, timeout=30, params={"count": 1000})
          response.raise_for_status()
          found = [r["id"] for r in response.json().get("Resources", [])
                   if r.get("https://mailu.io/schemas/scim/2.0/Group", {}).get("aliasAddress") == alias]
          link(SCIMProviderGroup, "group", group, f"group {group.name} ({alias})", found[0] if found else None)

      if not APPLY:
          print("Dry run: nothing was changed. Set APPLY=1 to create the links.")

   Each line of the report is one of:

   * ``to link`` / ``link``: an existing mailbox or alias for this user or
     group; the link is made with ``APPLY=1``.
   * ``linked``: already linked.
   * ``new``: no mailbox with this address. authentik will create one.
     Check that this is intended, and not a misspelt address.
   * ``CONFLICT``: linked to a different Mailu resource. Fix it by hand
     before going on.

5. Run a sync with dry run still on and read *Sync status*. Linked users and
   groups should only show updates. A *create* for an address that has a
   mailbox means the link is missing; a *delete* means something is wrong.
   Stop and investigate either.
6. Turn dry run off and sync. Check in Mailu that the mailboxes are still
   enabled and the aliases still have their members.

4.4 Require single sign-on
~~~~~~~~~~~~~~~~~~~~~~~~~~

Users can now sign in through authentik, but their passwords still work.
Before you take that away:

* Have users sign in to the web interface through authentik once, so that you
  know their authentik account and MFA work.
* While signed in that way, they set up their mail apps again: with OAuth2
  (see Part 2), or with a new application token for apps without OAuth2.
  These keep working after the switch, because they were created from an
  authentik sign-in.

Then add the domain to ``OIDC_REQUIRED_DOMAINS`` and restart the admin
container. From then on, the domain's passwords stop working for web sign-in,
IMAP, POP3, SMTP and WebDAV, and existing password sessions end. Application
tokens and OAuth2 grants created any other way stop working at the same
time, including every one created before the move; mail apps still using
them fail to sign in until they are set up again.

4.5 Mailboxes that are not people
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

A mailbox in a domain that requires single sign-on cannot use its password,
even if authentik does not know it. For a scanner, application or shared
mailbox, either:

* give it an application token, limited to the IP addresses that use it.
  An administrator who signed in through authentik creates it on the
  mailbox's *Authentication tokens* page; tokens created by a break-glass
  administrator or through the REST API are refused. It expires after at
  most a year, so note when to replace it; or
* move it to a domain that does not require single sign-on.

Shared mailboxes are usually better as aliases (authentik groups) that
deliver to their members.

4.6 After the move
~~~~~~~~~~~~~~~~~~

authentik is now the source of truth for the domain. Create, rename,
deactivate and delete users there, not in Mailu: authentik sends its own
values again at the next sync. Mailboxes that authentik has not linked,
mailboxes in domains outside ``SCIM_DOMAINS`` and break-glass accounts are
never changed by SCIM.

Checking the setup
------------------

1. Browser: open ``https://mail.example.com/sso/login``, enter an address in
   an SSO domain and select *Continue*. A failed login shows *OpenID Connect login failed*;
   the admin container log says why (``docker compose logs admin``), for
   example ``email is not verified`` (see 1.1) or ``user does not exist``.
2. Provisioning: create a test user in authentik with an address in a Mailu
   domain and bind it to the application. The mailbox should appear in
   Mailu within a minute. Deactivate it in authentik and check that Mailu
   shows it as disabled.
3. Mail client: add the test account in Thunderbird, choose OAuth2, sign in
   through authentik and approve. Check that mail can be read and sent.

Security notes
--------------

* Mailu validates authentik's ID tokens against its JWKS and checks the
  signature, algorithm, issuer, audience, expiry, nonce and PKCE state. Keep
  ``OIDC_REQUIRE_EMAIL_VERIFIED=true`` and make ``email_verified`` true only
  for addresses that users cannot change themselves.
* Keep at least one break-glass Mailu administrator (see below) so that you
  can still sign in if authentik is unavailable, and monitor its use.
* authentik needs its own break-glass account too, with a local credential.
  Mailu's break-glass account cannot help you repair authentik.
* Application tokens and OAuth2 grants only work for a mailbox that requires
  single sign-on if they were created from an authentik or verified passkey
  sign-in. Older ones stop working when ``OIDC_REQUIRED_DOMAINS`` applies, so
  a credential made before MFA cannot outlive it. Tokens for these
  mailboxes expire after at most a year.
* Mailu applies its own required actions after an authentik login, such as
  mandatory passkey enrollment, in the same way as after a password login.

Break-glass administrator
-------------------------

A break-glass account recovers Mailu when authentik is down, misconfigured or
compromised. It should be a dedicated global administrator, not someone's
everyday mailbox: Cyber Essentials asks for separate accounts for
administration, and NCSC accepts accounts without single sign-on only when
they are heavily monitored.

The simplest layout is a domain that holds nothing but break-glass accounts
and is in neither ``OIDC_REQUIRED_DOMAINS`` nor ``SCIM_DOMAINS``:

* The domain does not need to exist on the internet. Use a name reserved for
  private use, such as ``admin.internal`` or ``mailu.home.arpa``. Do not invent
  a name under a public top-level domain; someone else may own it, and mail
  that Mailu sends there would leave your server.
* Create the administrator, for example ``breakglass@admin.internal``, and
  turn off IMAP, POP3 and forwarding for it.
* Give it a passkey with user verification, or a long password stored offline.
* Welcome mails and notifications to it go nowhere useful. Monitor its use
  through the admin log instead.
* Sign in with it now and then, so that you know it still works.

If break-glass administrators must live in a domain that requires single
sign-on, list them in ``OIDC_BREAK_GLASS`` instead.

Ordinary users do not need a break-glass exception: when authentik is down,
mail apps keep working with their existing OAuth2 grants and authentication
tokens. Only new web sign-ins wait for authentik to return.

