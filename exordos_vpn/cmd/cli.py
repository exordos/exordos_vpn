#    Copyright 2025-2026 Genesis Corporation.
#
#    All Rights Reserved.
#
#    Licensed under the Apache License, Version 2.0 (the "License"); you may
#    not use this file except in compliance with the License. You may obtain
#    a copy of the License at
#
#         http://www.apache.org/licenses/LICENSE-2.0
#
#    Unless required by applicable law or agreed to in writing, software
#    distributed under the License is distributed on an "AS IS" BASIS, WITHOUT
#    WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the
#    License for the specific language governing permissions and limitations
#    under the License.

import base64
import io
import json
import os
import secrets
import string
import uuid

import click
import jinja2
import netaddr
from oslo_config import cfg
import pyotp
import qrcode
from restalchemy.common import config_opts as ra_config_opts
from restalchemy.common import contexts
from restalchemy.dm import filters as dm_filters
from restalchemy.storage import exceptions as ra_exceptions
from restalchemy.storage.sql import engines
from rich import console
from rich import table as rich_table
from rich import tree as rich_tree

from exordos_vpn.common import config
from exordos_vpn.common import constants as c
from exordos_vpn.common import firewall_kinds
from exordos_vpn.common import log as infra_log
from exordos_vpn.common import ovpn_config
from exordos_vpn.common import privatebin
from exordos_vpn.dm import models

CONSOLE = console.Console()
CONF = cfg.CONF
ra_config_opts.register_posgresql_db_opts(CONF)
config.register_service_config_opts_file_only()

# Set by _init_config from click's --config-dir
_CONFIG_DIR = None

FORMAT_TABLE = "table"
FORMAT_JSON = "json"


def _print_output(ctx, columns, rows):
    """Print data as a table or JSON depending on --format option."""
    fmt = ctx.obj.get("format", FORMAT_TABLE)
    if fmt == FORMAT_JSON:
        data = [dict(zip(columns, row, strict=False)) for row in rows]
        click.echo(json.dumps(data, indent=2, default=str))
    else:
        table = rich_table.Table(show_header=True, header_style="bold magenta")
        for col in columns:
            table.add_column(col)
        for row in rows:
            table.add_row(*[str(v) for v in row])
        CONSOLE.print(table)


def _resolve_network(session, identifier):
    """Resolve a network by UUID or name."""
    try:
        uuid.UUID(identifier)
        is_uuid = True
    except ValueError:
        is_uuid = False

    if is_uuid:
        res = models.Network.objects.get_one_or_none(
            session=session, filters={"uuid": dm_filters.EQ(identifier)}
        )
        if res:
            return res

    res = models.Network.objects.get_one_or_none(
        session=session, filters={"name": dm_filters.EQ(identifier)}
    )
    if res:
        return res

    CONSOLE.print(f"[red]Network not found: {identifier}[/red]")
    raise SystemExit(1)


def _resolve_service(session, identifier):
    """Resolve a service by UUID or name."""
    try:
        uuid.UUID(identifier)
        is_uuid = True
    except ValueError:
        is_uuid = False

    if is_uuid:
        res = models.Service.objects.get_one_or_none(
            session=session, filters={"uuid": dm_filters.EQ(identifier)}
        )
        if res:
            return res

    res = models.Service.objects.get_one_or_none(
        session=session, filters={"name": dm_filters.EQ(identifier)}
    )
    if res:
        return res

    CONSOLE.print(f"[red]Service not found: {identifier}[/red]")
    raise SystemExit(1)


def _resolve_department(session, identifier):
    """Resolve a department by UUID or name."""
    try:
        uuid.UUID(identifier)
        is_uuid = True
    except ValueError:
        is_uuid = False

    if is_uuid:
        res = models.Department.objects.get_one_or_none(
            session=session, filters={"uuid": dm_filters.EQ(identifier)}
        )
        if res:
            return res

    res = models.Department.objects.get_one_or_none(
        session=session, filters={"name": dm_filters.EQ(identifier)}
    )
    if res:
        return res

    CONSOLE.print(f"[red]Department not found: {identifier}[/red]")
    raise SystemExit(1)


def _department_creates_cycle(session, department, new_parent):
    """True if making new_parent the parent of department would create a
    cycle (walks new_parent's ancestor chain looking for department)."""
    seen = set()
    current = new_parent
    while current is not None:
        if current.uuid == department.uuid:
            return True
        if current.uuid in seen:
            # Pre-existing cycle upstream — refuse to attach to it.
            return True
        seen.add(current.uuid)
        if not current.parent:
            return False
        current = models.Department.objects.get_one_or_none(
            session=session,
            filters={"uuid": dm_filters.EQ(str(current.parent))},
        )
    return False


def _resolve_account(session, identifier):
    """Resolve an account by UUID or account_name.

    Tries UUID lookup first, then falls back to account_name.
    Raises SystemExit if account is not found.
    """
    # Try UUID lookup if identifier is a valid UUID
    try:
        uuid.UUID(identifier)
    except ValueError:
        is_uuid = False
    else:
        is_uuid = True

    if is_uuid:
        filters = {"uuid": dm_filters.EQ(identifier)}
        res = models.Account.objects.get_one_or_none(session=session, filters=filters)
        if res:
            return res

    # Try account_name
    filters = {"account_name": dm_filters.EQ(identifier)}
    res = models.Account.objects.get_one_or_none(session=session, filters=filters)
    if res:
        return res

    CONSOLE.print(f"[red]Account not found: {identifier}[/red]")
    raise SystemExit(1)


def _generate_pin(length=6):
    """Generate a random PIN with letters and digits of the given length."""
    alphabet = string.ascii_lowercase + string.digits
    return "".join(secrets.choice(alphabet) for _ in range(length))


def _generate_qr_base64(data):
    """Generate a QR code image and return it as a base64-encoded PNG string."""
    qr = qrcode.QRCode(
        error_correction=qrcode.constants.ERROR_CORRECT_L,
    )
    qr.add_data(data)
    qr.make(fit=True)
    img = qr.make_image(fill_color="black", back_color="white")
    buffered = io.BytesIO()
    img.save(buffered, format="PNG")
    img_str = base64.b64encode(buffered.getvalue()).decode("utf-8")
    return img_str


def _build_credentials_text(account_name, pin, otp_uri=None, otp_secret=None):
    """Build credentials markdown text for the user."""
    qr_base64 = ""
    if otp_uri:
        qr_base64 = _generate_qr_base64(otp_uri)

    template_name = CONF[c.COMMON_DOMAIN].credentials_template
    template_file = os.path.join(_CONFIG_DIR, template_name)
    with open(template_file, "r") as f:
        template = jinja2.Template(f.read())
    return template.render(
        account_name=account_name,
        pin=pin,
        qr_base64=qr_base64,
        otp_uri=otp_uri or "",
        otp_secret=otp_secret or "",
    )


def _resolve_otp_device(session, account, otp_uuid=None, with_disabled=False):
    """Resolve which OTP device to use for an account.

    One OTP device is shared across all accounts of the same user_id.

    - If otp_uuid is explicitly provided, use that device.
    - If no OTP devices exist for this user_id, create one and return it.
    - If exactly one OTP device exists for this user_id, use it.
    - If more than one exists, raise an error asking to specify.
    """
    if otp_uuid:
        filters = {"uuid": dm_filters.EQ(otp_uuid)}
        device = models.OtpDevice.objects.get_one(session=session, filters=filters)
        # Ensure the device is linked to this account
        link_filters = {
            "otp_device": dm_filters.EQ(device),
            "account": dm_filters.EQ(account),
        }
        existing = models.AccountOtpDevice.objects.get_all(
            session=session,
            filters=link_filters,
        )
        if not existing:
            rel = models.AccountOtpDevice(account=account, otp_device=device)
            rel.save(session=session)
        return device, False  # (device, created=False)

    # Search OTP devices by user_id (shared across all user's accounts)
    filters = {"user_id": dm_filters.EQ(account.user_id)}
    if not with_disabled:
        filters["status"] = dm_filters.EQ("ACTIVE")
    devices = models.OtpDevice.objects.get_all(session=session, filters=filters)

    if len(devices) == 0:
        # No OTP device exists for this user — create one
        otp_secret = pyotp.random_base32()
        device = models.OtpDevice(
            otp_secret=otp_secret,
            name="Default",
            user_id=account.user_id,
        )
        device.save(session=session)
        rel = models.AccountOtpDevice(account=account, otp_device=device)
        rel.save(session=session)
        return device, True  # (device, created)
    elif len(devices) == 1:
        device = devices[0]
        # Ensure the device is linked to this account
        link_filters = {
            "otp_device": dm_filters.EQ(device),
            "account": dm_filters.EQ(account),
        }
        existing = models.AccountOtpDevice.objects.get_all(
            session=session,
            filters=link_filters,
        )
        if not existing:
            rel = models.AccountOtpDevice(account=account, otp_device=device)
            rel.save(session=session)
        return device, False
    else:
        CONSOLE.print("User has multiple OTP devices. Please specify --otp-uuid.")
        table = rich_table.Table(show_header=True, header_style="bold magenta")
        table.add_column("uuid", style="dim", width=36)
        table.add_column("name")
        table.add_column("status")
        for d in devices:
            table.add_row(str(d.uuid), d.name, d.status)
        CONSOLE.print(table)
        raise SystemExit(1)


def _secure_print(*args, **kwargs):
    """Print sensitive data only if show-credentials is enabled in config."""
    if CONF[c.COMMON_DOMAIN].show_credentials:
        CONSOLE.print(*args, **kwargs)
    else:
        CONSOLE.print("[dim](credentials hidden, see PrivateBin link)[/dim]")


def _print_otp_qrcode(uri):
    """Print OTP provisioning URI as a QR code in the terminal."""
    if not CONF[c.COMMON_DOMAIN].show_credentials:
        return
    qr = qrcode.QRCode(
        error_correction=qrcode.constants.ERROR_CORRECT_L,
    )
    qr.add_data(uri)
    qr.make(fit=True)
    qr.print_ascii()


def _pbin_send(disable_pbin, text, config_file=None):
    """Send text and optionally a config file to PrivateBin."""
    try:
        if not disable_pbin and CONF[c.COMMON_DOMAIN].get("privatebin_endpoint"):
            endpoint = CONF[c.COMMON_DOMAIN].privatebin_endpoint
            files = []
            for path in ([config_file] if config_file else []) + list(
                CONF[c.COMMON_DOMAIN].pbin_additional_files or []
            ):
                with open(path, "rb") as f:
                    files.append((os.path.basename(path), f.read()))
            dl_link = privatebin.create_paste(
                endpoint,
                text=text,
                files=files or None,
                burn=True,
            )
            CONSOLE.print(f"One-time download link, lasts 1 week: {dl_link['url']}")
    except Exception as e:
        print(f"Upload to pbin failed, feel free to retry, error: {e}")


def _parse_kinds(kinds_str):
    """Parse kinds string into a list of FirewallKind instances."""
    if not kinds_str or not kinds_str.strip():
        return []
    kinds = []
    for kind_str in kinds_str.split(","):
        kind_str = kind_str.strip()
        if not kind_str:
            continue
        kinds.append(firewall_kinds.from_str(kind_str))
    return kinds


def _init_config(config_file, config_dir):
    """Parse oslo config from the given config file/dir path."""
    global _CONFIG_DIR
    _CONFIG_DIR = config_dir
    args = []
    if config_file:
        args.append("--config-file")
        args.append(config_file)
    if config_dir:
        args.append("--config-dir")
        args.append(config_dir)
    config.parse(args)
    infra_log.configure()
    engines.engine_factory.configure_postgresql_factory(CONF)


def _ensure_config(ctx):
    """Lazily initialize oslo config and DB session on first command use."""
    if not ctx.obj.get("_config_initialized"):
        _init_config(ctx.obj["config_file"], ctx.obj["config_dir"])
        ctx.obj["session_ctx"] = contexts.Context()
        ctx.obj["_config_initialized"] = True


@click.group()
@click.option(
    "--config-file",
    envvar="EXORDOS_VPN_CONFIG",
    help="Path to the configuration file.",
)
@click.option(
    "--config-dir",
    envvar="EXORDOS_VPN_CONFIG_DIR",
    default=f"/etc/{c.GLOBAL_SERVICE_NAME}",
    show_default=True,
    help="Directory for config and template files.",
)
@click.option(
    "--format",
    "output_format",
    type=click.Choice([FORMAT_TABLE, FORMAT_JSON], case_sensitive=False),
    default=FORMAT_TABLE,
    show_default=True,
    help="Output format.",
)
@click.pass_context
def cli(ctx, config_file, config_dir, output_format):
    """Exordos VPN CLI management tool."""
    ctx.ensure_object(dict)
    ctx.obj["config_file"] = config_file
    ctx.obj["config_dir"] = config_dir
    ctx.obj["format"] = output_format
    ctx.obj["_config_initialized"] = False


# --- Account commands ---


@cli.command("account-create")
@click.argument("user_id", type=str.lower)
@click.option(
    "--name",
    type=str.lower,
    default=None,
    help="Account name (auto-generated if not provided)",
)
@click.option(
    "--pin-length", type=int, default=6, help="PIN length (min 6, auto-generated)"
)
@click.option(
    "--access-type",
    type=click.Choice(["ALL", "RESTRICTED"]),
    default="RESTRICTED",
    help="Network access type (set during creation)",
)
@click.option("--tags", default="", help="Comma-separated tags for RESTRICTED access")
@click.option(
    "--departments",
    default="",
    help="Comma-separated departments (name or UUID) to add the account to",
)
@click.option(
    "--network",
    "network_name",
    default="default",
    show_default=True,
    help="Network name or UUID to assign this account to",
)
@click.option("--disable-pbin", is_flag=True, default=False)
@click.option(
    "--no-otp",
    is_flag=True,
    default=False,
    help="Disable OTP for this account: login is PIN-only and no OTP "
    "device is issued (can be toggled later with account-otp-required)",
)
@click.pass_context
def account_create(
    ctx,
    user_id,
    name,
    pin_length,
    access_type,
    tags,
    departments,
    network_name,
    disable_pbin,
    no_otp,
):
    """Create a new account."""
    _ensure_config(ctx)
    session_ctx = ctx.obj["session_ctx"]
    with session_ctx.session_manager() as session:
        network = _resolve_network(session, network_name)
        pin = _generate_pin(length=pin_length)
        generate_certs = CONF[c.COMMON_DOMAIN].generate_certs
        auth_type = "cert_and_password" if generate_certs else "password_only"

        kwargs = {}
        kwargs["user_id"] = user_id
        kwargs["pin"] = pin
        kwargs["pin_length"] = pin_length
        kwargs["auth_type"] = auth_type
        kwargs["account_name"] = name or user_id
        kwargs["network"] = network
        kwargs["otp_required"] = not no_otp

        if not kwargs["account_name"].startswith(user_id):
            kwargs["account_name"] = f"{user_id}_{kwargs['account_name']}"

        account = models.Account(**kwargs)
        try:
            account.save(session=session)
        except ra_exceptions.ConflictRecords:
            CONSOLE.print(
                f"[red]Error: Account with name "
                f"'{kwargs['account_name']}' already exists, please use another one.[/red]"
            )
            raise SystemExit(1)

        # Create a certificate if configured
        cert = None
        if generate_certs:
            cert = models.Certificate(
                user_id=user_id,
                account=account,
            )
            cert.save(session=session)

        # Set network access rules
        tag_list = [t.strip() for t in tags.split(",") if t.strip()] if tags else []
        account.network_access_type = access_type
        account.network_access_tags = tag_list
        account.save(session=session)

        # Link to departments (resolved upfront so a typo fails the whole
        # command before anything is printed/sent)
        department_names = []
        for identifier in [d.strip() for d in departments.split(",") if d.strip()]:
            dept = _resolve_department(session, identifier)
            models.AccountDepartment(account=account, department=dept).save(
                session=session
            )
            department_names.append(dept.name)

        # Resolve OTP device (new account — will create one), unless OTP
        # is disabled for this account: then login is PIN-only and no
        # device is needed at all.
        device = None
        otp_created = False
        if not no_otp:
            device, otp_created = _resolve_otp_device(session, account)

        otp_uri = None
        otp_secret = None
        if otp_created:
            otp_secret = device.get_decrypted_secret()
            otp_uri = pyotp.TOTP(otp_secret).provisioning_uri(
                name=account.account_name,
                issuer_name=CONF[c.COMMON_DOMAIN].otp_issuer_name,
            )

        CONSOLE.print(f"Account created with uuid: {account.uuid}")
        CONSOLE.print(f"Account name: {account.account_name}")
        CONSOLE.print(f"Network: {network.name}")
        CONSOLE.print(f"Auth type: {account.auth_type}")
        if department_names:
            CONSOLE.print(f"Departments: {', '.join(department_names)}")
        CONSOLE.print()
        _secure_print("[bold]Login:[/bold] " + account.account_name)
        _secure_print("[bold]PIN:[/bold] " + pin, style="bold yellow")
        if cert:
            CONSOLE.print(f"Certificate uuid: {cert.uuid}")
        if no_otp:
            CONSOLE.print("[bold]OTP:[/bold] disabled — login with PIN only")
        elif otp_created:
            CONSOLE.print(f"OTP device created: {device.uuid}")
            _secure_print("[bold]OTP Secret (base32):[/bold] " + otp_secret)
            _secure_print("[bold]OTP QR Code:[/bold]")
            _print_otp_qrcode(otp_uri)
            CONSOLE.print()
        else:
            CONSOLE.print(f"OTP device: {device.uuid} (existing)")
            CONSOLE.print("[bold]OTP:[/bold] Use previously issued OTP for VPN")

        # Generate config file and send everything to PrivateBin
        config_file = _account_generate_config(
            session,
            str(account.uuid),
            disable_pbin,
            send_to_pbin=False,
        )

        credentials_text = _build_credentials_text(
            account.account_name,
            pin,
            otp_uri=otp_uri,
            otp_secret=otp_secret,
        )
        _pbin_send(disable_pbin, text=credentials_text, config_file=config_file)


def _account_departments_map(session, account=None):
    """Return ({account_uuid: [department names]}, {account_uuid: granted
    tag set}) for one account or all of them."""
    departments = models.Department.objects.get_all(session=session)
    if not departments:
        return {}, {}
    link_filters = {"account": dm_filters.EQ(account)} if account else {}
    links = models.AccountDepartment.objects.get_all(
        session=session, filters=link_filters
    )
    dept_tags = models.department_effective_tags(departments)
    names, granted = {}, {}
    for link in links:
        acc_uuid = link.account.uuid
        names.setdefault(acc_uuid, []).append(link.department.name)
        granted.setdefault(acc_uuid, set()).update(
            dept_tags.get(link.department.uuid, set())
        )
    return names, granted


@cli.command("account-list")
@click.option("--user-id", default=None, help="Filter by user ID")
@click.option(
    "--full",
    is_flag=True,
    default=False,
    help="Also show departments and effective (own + departments) tags",
)
@click.pass_context
def account_list(ctx, user_id, full):
    """List accounts."""
    _ensure_config(ctx)
    session_ctx = ctx.obj["session_ctx"]
    with session_ctx.session_manager() as session:
        filters = {}
        if user_id:
            filters["user_id"] = dm_filters.EQ(user_id)
        accounts = models.Account.objects.get_all(session=session, filters=filters)
        dept_names, dept_granted = (
            _account_departments_map(session) if full else ({}, {})
        )
        columns = [
            "uuid",
            "user_id",
            "account_name",
            "auth_type",
            "otp",
            "status",
            "network",
            "network_access_type",
            "tags",
        ]
        if full:
            columns += ["departments", "effective_tags"]
        columns.append("updated_at")
        rows = []
        for a in accounts:
            row = [
                str(a.uuid),
                a.user_id,
                a.account_name,
                a.auth_type,
                "required" if a.otp_required else "off",
                a.status,
                a.network.name,
                a.network_access_type or "-",
                ", ".join(a.network_access_tags) if a.network_access_tags else "-",
            ]
            if full:
                effective = set(a.network_access_tags or []) | dept_granted.get(
                    a.uuid, set()
                )
                row += [
                    ", ".join(sorted(dept_names.get(a.uuid, []))) or "-",
                    ", ".join(sorted(effective)) or "-",
                ]
            row.append(a.updated_at.isoformat() if a.updated_at else "-")
            rows.append(tuple(row))
        _print_output(ctx, columns, rows)


@cli.command("account-show")
@click.argument("account")
@click.pass_context
def account_show(ctx, account):
    """Show full information about an account."""
    _ensure_config(ctx)
    session_ctx = ctx.obj["session_ctx"]
    with session_ctx.session_manager() as session:
        acc = _resolve_account(session, account)

        client_ip = "-"
        if acc.address_offset:
            try:
                ip, _ = acc.network.ip_for_offset(acc.address_offset)
                client_ip = str(ip)
            except ValueError:
                client_ip = "(unresolvable)"

        CONSOLE.print(f"Account: {acc.account_name} ({acc.uuid})")
        CONSOLE.print(f"User ID: {acc.user_id}")
        CONSOLE.print(f"Status: {acc.status}")
        CONSOLE.print(f"Auth type: {acc.auth_type}")
        CONSOLE.print(
            f"OTP: {'required' if acc.otp_required else 'off (PIN-only login)'}"
        )
        CONSOLE.print(f"PIN length: {acc.pin_length}")
        CONSOLE.print(f"Network: {acc.network.name}")
        CONSOLE.print(f"Client IP: {client_ip}")
        CONSOLE.print(f"Access type: {acc.network_access_type}")
        CONSOLE.print(f"Tags: {', '.join(acc.network_access_tags or []) or '(none)'}")

        dept_names, dept_granted = _account_departments_map(session, account=acc)
        names = sorted(dept_names.get(acc.uuid, []))
        effective = set(acc.network_access_tags or []) | dept_granted.get(
            acc.uuid, set()
        )
        CONSOLE.print(f"Departments: {', '.join(names) or '(none)'}")
        CONSOLE.print(
            f"Effective tags (own + departments): "
            f"{', '.join(sorted(effective)) or '(none)'}"
        )

        otp_rels = models.AccountOtpDevice.objects.get_all(
            session=session, filters={"account": dm_filters.EQ(acc)}
        )
        devices = ", ".join(
            f"{rel.otp_device.uuid} ({rel.otp_device.status})" for rel in otp_rels
        )
        CONSOLE.print(f"OTP devices: {devices or '(none)'}")

        certs = models.Certificate.objects.get_all(
            session=session, filters={"account": dm_filters.EQ(acc)}
        )
        CONSOLE.print(
            f"Certificates: {', '.join(str(c.uuid) for c in certs) or '(none)'}"
        )
        if acc.updated_at:
            CONSOLE.print(f"Updated at: {acc.updated_at.isoformat()}")


@cli.command("account-disable")
@click.argument("account")
@click.pass_context
def account_disable(ctx, account):
    """Disable an account."""
    _ensure_config(ctx)
    session_ctx = ctx.obj["session_ctx"]
    with session_ctx.session_manager() as session:
        acc = _resolve_account(session, account)
        acc.disable(session=session)

        CONSOLE.print(f"Account {acc.uuid} ({acc.account_name}) disabled")


@cli.command("account-enable")
@click.argument("account")
@click.pass_context
def account_enable(ctx, account):
    """Re-enable a disabled account, keeping its client IP.

    Only possible while the account still holds its address offset: once
    the scheduler has freed it (see clean-unused-offsets-days) the IP may
    already belong to someone else and the account cannot be revived.
    """
    _ensure_config(ctx)
    session_ctx = ctx.obj["session_ctx"]
    with session_ctx.session_manager() as session:
        acc = _resolve_account(session, account)
        # Re-read under a row lock: the scheduler may be freeing this very
        # offset right now, and save() writes the whole row back — an
        # unlocked read would resurrect an offset that has meanwhile been
        # handed to another account.
        acc = models.Account.objects.get_one(
            session=session,
            filters={"uuid": dm_filters.EQ(str(acc.uuid))},
            locked=True,
        )

        if acc.status == "ACTIVE":
            CONSOLE.print(f"Account {acc.uuid} ({acc.account_name}) is already active")
            return

        if not acc.address_offset:
            CONSOLE.print(
                f"[red]Account {acc.account_name} ({acc.uuid}) has no address "
                f"offset[/red] — it was freed after the account had stayed "
                f"disabled for too long, and its IP may already belong to "
                f"another account. Create a new account instead."
            )
            raise SystemExit(1)

        acc.enable(session=session)

        try:
            client_ip, _ = acc.network.ip_for_offset(acc.address_offset)
        except ValueError:
            client_ip = "(unresolvable)"
        CONSOLE.print(f"Account {acc.uuid} ({acc.account_name}) enabled")
        CONSOLE.print(f"Client IP: {client_ip} (unchanged)")


@cli.command("account-otp-required")
@click.argument("account")
@click.argument("required", type=click.Choice(["on", "off"]))
@click.pass_context
def account_otp_required(ctx, account, required):
    """Toggle the OTP requirement for an account.

    With OTP off the whole VPN password is the PIN (no OTP code appended,
    no OTP device needed). PIN and OTP devices are left untouched, so
    turning OTP back on restores the previous PIN+OTP login.
    """
    _ensure_config(ctx)
    session_ctx = ctx.obj["session_ctx"]
    with session_ctx.session_manager() as session:
        acc = _resolve_account(session, account)
        new_value = required == "on"
        changed = acc.otp_required != new_value
        acc.otp_required = new_value
        acc.save(session=session)

        # A cached login must not outlive the toggle: a PIN-only password
        # cached while OTP was off would keep authenticating after OTP is
        # re-enabled (and a cached PIN+OTP one after it's disabled).
        if changed:
            auth_cache = models.AccountAuthCache.objects.get_one_or_none(
                session=session, filters={"account": dm_filters.EQ(acc)}
            )
            if auth_cache:
                auth_cache.delete(session=session)
                CONSOLE.print("Cached login invalidated.")

        CONSOLE.print(
            f"Account {acc.account_name} ({acc.uuid}) OTP requirement: {required}"
        )
        if required == "off":
            CONSOLE.print(
                "Login is now PIN-only: the client must enter just the PIN, "
                "[bold]without[/bold] an OTP code appended."
            )
        else:
            rels = models.AccountOtpDevice.objects.get_all(
                session=session, filters={"account": dm_filters.EQ(acc)}
            )
            if not any(rel.otp_device.status == "ACTIVE" for rel in rels):
                CONSOLE.print(
                    "[red]Warning:[/red] this account has no active OTP "
                    "device, so it cannot log in until one is issued — "
                    "use account-reset or account-set-otp."
                )


def _account_generate_config(
    session, account_identifier, disable_pbin=False, send_to_pbin=True
):
    """Generate .ovpn config file. Returns the config file path."""
    account = _resolve_account(session, account_identifier)

    if not os.path.exists(CONF[c.COMMON_DOMAIN].openvpn_client_configs_dir):
        os.makedirs(CONF[c.COMMON_DOMAIN].openvpn_client_configs_dir)

    config_name = f"{account.user_id}.{account.account_name}.ovpn"
    config_file = os.path.join(
        CONF[c.COMMON_DOMAIN].openvpn_client_configs_dir,
        config_name,
    )

    if account.auth_type == "cert_and_password":
        # Find the linked certificate for the standard template
        cert_filters = {"account": dm_filters.EQ(str(account.uuid))}
        cert = models.Certificate.objects.get_one(session=session, filters=cert_filters)
        fd = os.open(config_file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o660)
        with os.fdopen(fd, "w") as f:
            f.write(ovpn_config.generate_ovpn_config(cert))
    else:
        # password_only — 2FA config without cert/key
        fd = os.open(config_file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o660)
        with os.fdopen(fd, "w") as f:
            f.write(ovpn_config.generate_ovpn_config(account))

    CONSOLE.print(f"Configuration file generated at {config_file}")
    if send_to_pbin:
        _pbin_send(
            disable_pbin,
            text="Download your config from attachment",
            config_file=config_file,
        )
    return config_file


@cli.command("account-generate-config")
@click.argument("account")
@click.option(
    "--otp-uuid",
    default=None,
    help="OTP device uuid (required if account has multiple OTP devices)",
)
@click.option("--disable-pbin", is_flag=True, default=False)
@click.pass_context
def account_generate_config_cmd(ctx, account, otp_uuid, disable_pbin):
    """Generate .ovpn config file for an account."""
    _ensure_config(ctx)
    session_ctx = ctx.obj["session_ctx"]
    with session_ctx.session_manager() as session:
        _account_generate_config(session, account, disable_pbin)


@cli.command("account-network-show", hidden=True)
@click.argument("account")
@click.pass_context
def account_network_show(ctx, account):
    """Deprecated alias for account-show."""
    CONSOLE.print(
        "[yellow]account-network-show is deprecated, use account-show[/yellow]"
    )
    ctx.invoke(account_show, account=account)


@cli.command("account-network-reset")
@click.argument("account")
@click.option(
    "--access-type",
    type=click.Choice(["ALL", "RESTRICTED"]),
    default="RESTRICTED",
    help="Network access type",
)
@click.option("--tags", default="", help="Comma-separated tags for RESTRICTED access")
@click.pass_context
def account_reset_network_access(ctx, account, access_type, tags):
    """Reset network access type and tags for an account (full overwrite)."""
    _ensure_config(ctx)
    session_ctx = ctx.obj["session_ctx"]
    with session_ctx.session_manager() as session:
        acc = _resolve_account(session, account)

        tag_list = [t.strip() for t in tags.split(",") if t.strip()] if tags else []

        # If no explicit options, confirm before resetting to defaults
        is_default = access_type == "RESTRICTED" and not tag_list
        if is_default:
            current_tags = acc.network_access_tags or []
            CONSOLE.print(
                f"Account {acc.account_name} ({acc.uuid}) "
                f"current: {acc.network_access_type}, "
                f"tags: {', '.join(current_tags) or '(none)'}"
            )
            if not click.confirm("Reset to RESTRICTED with no tags?"):
                raise SystemExit(0)

        acc.network_access_type = access_type
        acc.network_access_tags = tag_list
        acc.save(session=session)

        CONSOLE.print(
            f"Account {acc.account_name} ({acc.uuid}) "
            f"network access reset to {access_type}"
        )
        if tag_list:
            CONSOLE.print(f"Tags: {', '.join(tag_list)}")


@cli.command("account-network-add-tag")
@click.argument("account")
@click.argument("tags")
@click.pass_context
def account_add_network_tag(ctx, account, tags):
    """Add network access tags to an account."""
    _ensure_config(ctx)
    session_ctx = ctx.obj["session_ctx"]
    with session_ctx.session_manager() as session:
        acc = _resolve_account(session, account)

        new_tags = [t.strip() for t in tags.split(",") if t.strip()]
        existing = list(acc.network_access_tags or [])
        added = [t for t in new_tags if t not in existing]
        acc.network_access_tags = existing + added
        acc.save(session=session)

        CONSOLE.print(
            f"Account {acc.account_name} ({acc.uuid}) tags added: {', '.join(added)}"
        )
        CONSOLE.print(f"Current tags: {', '.join(acc.network_access_tags)}")


@cli.command("account-network-remove-tag")
@click.argument("account")
@click.argument("tags")
@click.pass_context
def account_remove_network_tag(ctx, account, tags):
    """Remove network access tags from an account."""
    _ensure_config(ctx)
    session_ctx = ctx.obj["session_ctx"]
    with session_ctx.session_manager() as session:
        acc = _resolve_account(session, account)

        remove_tags = [t.strip() for t in tags.split(",") if t.strip()]
        existing = list(acc.network_access_tags or [])
        acc.network_access_tags = [t for t in existing if t not in remove_tags]
        acc.save(session=session)

        CONSOLE.print(
            f"Account {acc.account_name} ({acc.uuid}) "
            f"tags removed: {', '.join(remove_tags)}"
        )
        CONSOLE.print(f"Current tags: {', '.join(acc.network_access_tags)}")


# --- OTP device commands ---


@cli.command("otp-add")
@click.argument("user_id")
@click.option("--name", default="Default", help="Device name")
@click.option("--disable-pbin", is_flag=True, default=False)
@click.pass_context
def otp_add(ctx, user_id, name, disable_pbin):
    """Add an OTP device to a user."""
    _ensure_config(ctx)
    session_ctx = ctx.obj["session_ctx"]
    with session_ctx.session_manager() as session:
        secret = pyotp.random_base32()
        device = models.OtpDevice(
            otp_secret=secret,
            name=name,
            user_id=user_id,
        )
        device.save(session=session)

        # Link the device to all active accounts of this user
        filters = {
            "user_id": dm_filters.EQ(user_id),
            "status": dm_filters.EQ("ACTIVE"),
        }
        accounts = models.Account.objects.get_all(session=session, filters=filters)
        for acc in accounts:
            link_filters = {
                "otp_device": dm_filters.EQ(device),
                "account": dm_filters.EQ(acc),
            }
            existing = models.AccountOtpDevice.objects.get_all(
                session=session,
                filters=link_filters,
            )
            if not existing:
                rel = models.AccountOtpDevice(account=acc, otp_device=device)
                rel.save(session=session)

        uri = pyotp.TOTP(secret).provisioning_uri(
            name=user_id,
            issuer_name=CONF[c.COMMON_DOMAIN].otp_issuer_name,
        )
        CONSOLE.print(f"OTP device added: {device.uuid}")
        CONSOLE.print(f"Device name: {device.name}")
        _secure_print(f"Secret (base32): {secret}")
        _secure_print("[bold]OTP QR Code:[/bold]")
        _print_otp_qrcode(uri)
        CONSOLE.print("Scan the QR code with your authenticator app.")

        qr_base64 = _generate_qr_base64(uri)
        pbin_text = f"# Your OTP\n\n![QR](data:image/png;base64,{qr_base64})"
        _pbin_send(disable_pbin, text=pbin_text)


@cli.command("otp-list")
@click.argument("user_id")
@click.pass_context
def otp_list(ctx, user_id):
    """List OTP devices for a user."""
    _ensure_config(ctx)
    session_ctx = ctx.obj["session_ctx"]
    with session_ctx.session_manager() as session:
        filters = {"user_id": dm_filters.EQ(user_id)}
        devices = models.OtpDevice.objects.get_all(session=session, filters=filters)
        columns = ["uuid", "name", "otp_type", "status", "accounts"]
        rows = []
        for d in devices:
            link_filters = {"otp_device": dm_filters.EQ(d)}
            rels = models.AccountOtpDevice.objects.get_all(
                session=session,
                filters=link_filters,
            )
            account_names = ", ".join(r.account.account_name for r in rels)
            rows.append(
                (
                    str(d.uuid),
                    d.name,
                    d.otp_type,
                    d.status,
                    account_names,
                )
            )
        _print_output(ctx, columns, rows)


@cli.command("otp-remove")
@click.argument("uuid")
@click.pass_context
def otp_remove(ctx, uuid):
    """Disable an OTP device."""
    _ensure_config(ctx)
    session_ctx = ctx.obj["session_ctx"]
    with session_ctx.session_manager() as session:
        filters = {"uuid": dm_filters.EQ(uuid)}
        device = models.OtpDevice.objects.get_one(session=session, filters=filters)
        device.disable(session=session)

        CONSOLE.print(f"OTP device {device.uuid} ({device.name}) disabled")


@cli.command("account-set-otp")
@click.argument("account")
@click.option("--otp-uuid", default=None, help="UUID of existing OTP device to assign")
@click.pass_context
def account_set_otp(ctx, account, otp_uuid):
    """Set or replace the OTP device for an account.

    If --otp-uuid is provided, assign that existing device.
    Otherwise, create a new OTP device for the user.
    """
    _ensure_config(ctx)
    session_ctx = ctx.obj["session_ctx"]
    with session_ctx.session_manager() as session:
        acc = _resolve_account(session, account)

        # Remove existing OTP device links for this account
        link_filters = {"account": dm_filters.EQ(acc)}
        old_rels = models.AccountOtpDevice.objects.get_all(
            session=session,
            filters=link_filters,
        )
        for rel in old_rels:
            rel.delete(session=session)

        # Resolve the new OTP device
        device, otp_created = _resolve_otp_device(
            session,
            acc,
            otp_uuid=otp_uuid,
        )

        if otp_created:
            otp_secret = device.get_decrypted_secret()
            otp_uri = pyotp.TOTP(otp_secret).provisioning_uri(
                name=acc.account_name,
                issuer_name=CONF[c.COMMON_DOMAIN].otp_issuer_name,
            )
            CONSOLE.print(f"New OTP device created: {device.uuid}")
            _secure_print(f"Secret (base32): {otp_secret}")
            _secure_print("[bold]OTP QR Code:[/bold]")
            _print_otp_qrcode(otp_uri)
            CONSOLE.print("Scan the QR code with your authenticator app.")
        else:
            CONSOLE.print(f"OTP device assigned: {device.uuid} ({device.name})")
            CONSOLE.print("[bold]OTP:[/bold] Use previously issued OTP for VPN")


@cli.command("account-reset")
@click.argument("account")
@click.option(
    "--pin-length", type=int, default=6, help="PIN length (min 6, auto-generated)"
)
@click.option(
    "--otp-uuid",
    default=None,
    help="OTP device uuid (required if account has multiple OTP devices)",
)
@click.option("--disable-pbin", is_flag=True, default=False)
@click.pass_context
def account_reset(ctx, account, pin_length, otp_uuid, disable_pbin):
    """Reset PIN and OTP secret for an account."""
    from exordos_vpn.common import crypto
    from exordos_vpn.dm import models as dm_models

    _ensure_config(ctx)
    session_ctx = ctx.obj["session_ctx"]
    with session_ctx.session_manager() as session:
        acc = _resolve_account(session, account)

        CONSOLE.print(
            f"[red]Warning:[/red] Resetting account "
            f"{acc.account_name} ({acc.uuid}). "
            f"The client will [bold]no longer be able to connect[/bold] "
            f"with the old PIN and OTP code."
        )
        if not click.confirm("Proceed with reset?"):
            raise SystemExit(0)

        # Reset PIN and clear auth cache so old cached credentials can't be replayed.
        new_pin = _generate_pin(length=pin_length)
        new_salt = dm_models._generate_salt()
        global_salt = CONF[c.COMMON_DOMAIN].global_salt
        acc.pin_salt = new_salt
        acc.pin_hash = dm_models._generate_pin_hash(new_pin, new_salt, global_salt)
        acc.pin_length = pin_length
        acc.save(session=session)

        auth_cache = dm_models.AccountAuthCache.objects.get_one_or_none(
            session=session, filters={"account": dm_filters.EQ(acc)}
        )
        if auth_cache:
            auth_cache.delete(session=session)

        # Reset OTP: find or create a device — unless OTP is disabled for
        # this account (PIN-only login), where a device would be useless.
        otp_uri = None
        new_secret = None
        if acc.otp_required:
            device, otp_created = _resolve_otp_device(session, acc, otp_uuid=otp_uuid)
            new_secret = pyotp.random_base32()
            device.otp_secret = crypto.encrypt_otp_secret(new_secret)
            device.save(session=session)

            # Build OTP URI and display
            otp_uri = pyotp.TOTP(new_secret).provisioning_uri(
                name=acc.account_name,
                issuer_name=CONF[c.COMMON_DOMAIN].otp_issuer_name,
            )

        CONSOLE.print(f"Account {acc.uuid} ({acc.account_name}) reset")
        _secure_print(f"[bold]New PIN:[/bold] {new_pin}", style="bold yellow")
        if acc.otp_required:
            _secure_print(f"New OTP secret (base32): {new_secret}")
            _secure_print("[bold]OTP QR Code:[/bold]")
            _print_otp_qrcode(otp_uri)
        else:
            CONSOLE.print("[bold]OTP:[/bold] disabled — login with PIN only")

        # Generate config file and send everything to PrivateBin
        config_file = _account_generate_config(
            session,
            str(acc.uuid),
            disable_pbin,
            send_to_pbin=False,
        )

        credentials_text = _build_credentials_text(
            acc.account_name,
            new_pin,
            otp_uri=otp_uri,
            otp_secret=new_secret,
        )
        _pbin_send(disable_pbin, text=credentials_text, config_file=config_file)


@cli.command("account-reset-pin")
@click.argument("account")
@click.option(
    "--pin-length", type=int, default=6, help="PIN length (min 6, auto-generated)"
)
@click.option("--disable-pbin", is_flag=True, default=False)
@click.pass_context
def account_reset_pin(ctx, account, pin_length, disable_pbin):
    """Reset only the PIN for an account."""
    from exordos_vpn.dm import models as dm_models

    _ensure_config(ctx)
    session_ctx = ctx.obj["session_ctx"]
    with session_ctx.session_manager() as session:
        acc = _resolve_account(session, account)

        new_pin = _generate_pin(length=pin_length)
        new_salt = dm_models._generate_salt()
        global_salt = CONF[c.COMMON_DOMAIN].global_salt
        acc.pin_salt = new_salt
        acc.pin_hash = dm_models._generate_pin_hash(new_pin, new_salt, global_salt)
        acc.pin_length = pin_length
        acc.save(session=session)

        auth_cache = dm_models.AccountAuthCache.objects.get_one_or_none(
            session=session, filters={"account": dm_filters.EQ(acc)}
        )
        if auth_cache:
            auth_cache.delete(session=session)

        CONSOLE.print(f"Account {acc.uuid} ({acc.account_name}) PIN reset")
        _secure_print(f"[bold]New PIN:[/bold] {new_pin}", style="bold yellow")

        pbin_text = f"New pin for {acc.account_name}: `{new_pin}`"
        _pbin_send(disable_pbin, text=pbin_text)


# --- Address allocation history commands ---


def _sort_key_ip(value):
    """Numeric sort key for an IP string, tolerant of odd values."""
    try:
        return (0, int(netaddr.IPAddress(value)))
    except (netaddr.AddrFormatError, ValueError):
        return (1, value)


def _allocation_status(alloc):
    return "active" if alloc.released_at is None else "released"


@cli.command("address-list")
@click.option(
    "--network", "network_name", default=None, help="Filter by network (name or UUID)"
)
@click.option(
    "--active",
    is_flag=True,
    default=False,
    help="Only IPs with a current owner (an open allocation); with "
    "--history, only currently-open spans",
)
@click.option(
    "--history",
    is_flag=True,
    default=False,
    help="Expand each IP into its full ownership history (every span, "
    "oldest first per IP) instead of one aggregated row",
)
@click.pass_context
def address_list(ctx, network_name, active, history):
    """List every IP that has ever been allocated, with its current owner.

    One row per distinct (network, IP): the current owner is the account
    holding the still-open allocation span, if any. Pass --history to
    instead dump every ownership span grouped by IP (the full ownership
    history), or use address-history for a purely chronological view.
    Honors --format json.
    """
    _ensure_config(ctx)
    session_ctx = ctx.obj["session_ctx"]
    with session_ctx.session_manager() as session:
        filters = {}
        if network_name:
            network = _resolve_network(session, network_name)
            filters["network_uuid"] = dm_filters.EQ(str(network.uuid))
        allocations = models.AddressAllocation.objects.get_all(
            session=session, filters=filters
        )

        if history:
            # One row per span, grouped by IP then chronological, so the
            # whole ownership history exports in IP order.
            allocations.sort(key=lambda a: (_sort_key_ip(a.ip), a.allocated_at))
            columns = [
                "ip",
                "offset",
                "network",
                "account_name",
                "user_id",
                "allocated_at",
                "released_at",
                "reason",
                "status",
            ]
            rows = []
            for a in allocations:
                if active and a.released_at is not None:
                    continue
                rows.append(
                    (
                        a.ip,
                        a.address_offset,
                        a.network_name,
                        a.account_name,
                        a.user_id,
                        a.allocated_at.isoformat(),
                        a.released_at.isoformat() if a.released_at else "-",
                        a.release_reason or "-",
                        _allocation_status(a),
                    )
                )
            _print_output(ctx, columns, rows)
            return

        # Aggregate spans per (network, ip).
        by_ip = {}
        for a in allocations:
            key = (str(a.network_uuid), a.ip)
            agg = by_ip.setdefault(
                key,
                {
                    "network": a.network_name,
                    "ip": a.ip,
                    "offset": a.address_offset,
                    "owners": 0,
                    "current_owner": "-",
                    "first_allocated": a.allocated_at,
                    "last_activity": a.allocated_at,
                },
            )
            agg["owners"] += 1
            agg["first_allocated"] = min(agg["first_allocated"], a.allocated_at)
            agg["last_activity"] = max(
                agg["last_activity"], a.released_at or a.allocated_at
            )
            if a.released_at is None:
                agg["current_owner"] = a.account_name

        rows = []
        for agg in sorted(by_ip.values(), key=lambda r: _sort_key_ip(r["ip"])):
            if active and agg["current_owner"] == "-":
                continue
            rows.append(
                (
                    agg["ip"],
                    agg["offset"],
                    agg["network"],
                    agg["current_owner"],
                    agg["owners"],
                    agg["first_allocated"].isoformat(),
                    agg["last_activity"].isoformat(),
                )
            )

        columns = [
            "ip",
            "offset",
            "network",
            "current_owner",
            "owners",
            "first_allocated",
            "last_activity",
        ]
        _print_output(ctx, columns, rows)


@cli.command("address-history")
@click.option("--ip", default=None, help="Filter by client IP")
@click.option(
    "--network", "network_name", default=None, help="Filter by network (name or UUID)"
)
@click.option("--user-id", default=None, help="Filter by user ID")
@click.option(
    "--account",
    default=None,
    help="Filter by account (name or UUID) — matches its allocation history",
)
@click.option(
    "--active",
    is_flag=True,
    default=False,
    help="Only currently-open allocations (not yet released)",
)
@click.option(
    "--sort",
    "sort_by",
    type=click.Choice(["offset", "time"]),
    default="offset",
    show_default=True,
    help="Order rows grouped by network + offset (chronological within "
    "each offset), or purely by allocation time",
)
@click.pass_context
def address_history(ctx, ip, network_name, user_id, account, active, sort_by):
    """Show the ownership timeline of allocated IPs.

    Each row is one ownership span (who held which IP, from when to when).
    Rows are grouped by network + offset by default (chronological within
    each offset); pass --sort time for a purely chronological view.
    Filter by --ip/--network/--user-id/--account and export with
    --format json.
    """
    _ensure_config(ctx)
    session_ctx = ctx.obj["session_ctx"]
    with session_ctx.session_manager() as session:
        filters = {}
        if ip:
            filters["ip"] = dm_filters.EQ(ip)
        if user_id:
            filters["user_id"] = dm_filters.EQ(user_id)
        if network_name:
            network = _resolve_network(session, network_name)
            filters["network_uuid"] = dm_filters.EQ(str(network.uuid))
        if account:
            acc = _resolve_account(session, account)
            filters["account_uuid"] = dm_filters.EQ(str(acc.uuid))

        allocations = models.AddressAllocation.objects.get_all(
            session=session, filters=filters
        )
        if sort_by == "offset":
            allocations.sort(
                key=lambda a: (a.network_name, a.address_offset, a.allocated_at)
            )
        else:
            allocations.sort(key=lambda a: a.allocated_at)

        columns = [
            "ip",
            "offset",
            "network",
            "user_id",
            "account_name",
            "account_uuid",
            "allocated_at",
            "released_at",
            "reason",
            "status",
        ]
        rows = []
        for a in allocations:
            if active and a.released_at is not None:
                continue
            rows.append(
                (
                    a.ip,
                    a.address_offset,
                    a.network_name,
                    a.user_id,
                    a.account_name,
                    str(a.account_uuid),
                    a.allocated_at.isoformat(),
                    a.released_at.isoformat() if a.released_at else "-",
                    a.release_reason or "-",
                    _allocation_status(a),
                )
            )
        _print_output(ctx, columns, rows)


# --- Network commands ---


@cli.command("network-create")
@click.argument("name", type=str.lower)
@click.option(
    "--subnets",
    required=True,
    help="Comma-separated list of subnets (e.g. 10.8.0.0/24,10.9.0.0/24)",
)
@click.option("--description", default="", help="Network description")
@click.pass_context
def network_create(ctx, name, subnets, description):
    """Create a new named VPN network (subnet pool)."""
    _ensure_config(ctx)
    session_ctx = ctx.obj["session_ctx"]
    with session_ctx.session_manager() as session:
        subnet_list = [
            netaddr.IPNetwork(s.strip()) for s in subnets.split(",") if s.strip()
        ]
        network = models.Network(
            name=name,
            subnets=subnet_list,
            description=description,
        )
        try:
            network.save(session=session)
        except ra_exceptions.ConflictRecords:
            CONSOLE.print(f"[red]Error: Network '{name}' already exists.[/red]")
            raise SystemExit(1)

        CONSOLE.print(f"Network created: {network.uuid}")
        CONSOLE.print(f"Name: {network.name}")
        CONSOLE.print(f"Subnets: {', '.join(str(s) for s in subnet_list)}")
        if description:
            CONSOLE.print(f"Description: {description}")


@cli.command("network-list")
@click.pass_context
def network_list(ctx):
    """List all VPN networks."""
    _ensure_config(ctx)
    session_ctx = ctx.obj["session_ctx"]
    with session_ctx.session_manager() as session:
        networks = models.Network.objects.get_all(session=session)
        columns = ["uuid", "name", "subnets", "description"]
        rows = [
            (
                str(n.uuid),
                n.name,
                ", ".join(str(s) for s in n.subnets),
                n.description or "-",
            )
            for n in networks
        ]
        _print_output(ctx, columns, rows)


@cli.command("network-add-subnet")
@click.argument("network")
@click.argument("subnets")
@click.pass_context
def network_add_subnet(ctx, network, subnets):
    """Add subnets to a network."""
    _ensure_config(ctx)
    session_ctx = ctx.obj["session_ctx"]
    with session_ctx.session_manager() as session:
        net = _resolve_network(session, network)
        new_subnets = [
            netaddr.IPNetwork(s.strip()) for s in subnets.split(",") if s.strip()
        ]
        existing = list(net.subnets or [])
        added = [s for s in new_subnets if s not in existing]
        net.subnets = existing + added
        net.save(session=session)

        CONSOLE.print(
            f"Network {net.name} ({net.uuid}) subnets added: "
            f"{', '.join(str(s) for s in added)}"
        )
        CONSOLE.print(f"Current subnets: {', '.join(str(s) for s in net.subnets)}")


@cli.command("network-remove-subnet")
@click.argument("network")
@click.argument("subnets")
@click.pass_context
def network_remove_subnet(ctx, network, subnets):
    """Remove subnets from a network."""
    _ensure_config(ctx)
    session_ctx = ctx.obj["session_ctx"]
    with session_ctx.session_manager() as session:
        net = _resolve_network(session, network)
        remove = {netaddr.IPNetwork(s.strip()) for s in subnets.split(",") if s.strip()}
        net.subnets = [
            s for s in net.subnets if netaddr.IPNetwork(str(s)) not in remove
        ]
        net.save(session=session)

        CONSOLE.print(
            f"Network {net.name} ({net.uuid}) subnets removed: "
            f"{', '.join(str(s) for s in remove)}"
        )
        CONSOLE.print(f"Current subnets: {', '.join(str(s) for s in net.subnets)}")


@cli.command("network-delete")
@click.argument("network")
@click.pass_context
def network_delete(ctx, network):
    """Delete a network (only if no accounts are assigned to it)."""
    _ensure_config(ctx)
    session_ctx = ctx.obj["session_ctx"]
    with session_ctx.session_manager() as session:
        net = _resolve_network(session, network)
        count = models.Account.objects.count(
            session=session, filters={"network": dm_filters.EQ(net)}
        )
        if count > 0:
            CONSOLE.print(
                f"[red]Cannot delete network '{net.name}': "
                f"{count} account(s) still assigned.[/red]"
            )
            raise SystemExit(1)
        net.delete(session=session)
        CONSOLE.print(f"Network {net.name} ({net.uuid}) deleted")


# --- Department commands ---


@cli.command("department-create")
@click.argument("name", type=str.lower)
@click.option("--parent", default=None, help="Parent department (name or UUID)")
@click.option(
    "--tags",
    default="",
    help="Comma-separated network access tags granted to member accounts "
    "(and accounts of child departments)",
)
@click.option("--description", default="", help="Department description")
@click.pass_context
def department_create(ctx, name, parent, tags, description):
    """Create a department (org-structure node carrying access tags)."""
    _ensure_config(ctx)
    session_ctx = ctx.obj["session_ctx"]
    with session_ctx.session_manager() as session:
        parent_dept = _resolve_department(session, parent) if parent else None
        tag_list = [t.strip() for t in tags.split(",") if t.strip()]

        department = models.Department(
            name=name,
            parent=parent_dept.uuid if parent_dept else None,
            network_access_tags=tag_list,
            description=description,
        )
        try:
            department.save(session=session)
        except ra_exceptions.ConflictRecords:
            CONSOLE.print(f"[red]Error: Department '{name}' already exists.[/red]")
            raise SystemExit(1)

        CONSOLE.print(f"Department created: {department.uuid}")
        CONSOLE.print(f"Name: {department.name}")
        if parent_dept:
            CONSOLE.print(f"Parent: {parent_dept.name}")
        if tag_list:
            CONSOLE.print(f"Tags: {', '.join(tag_list)}")


def _department_children(departments):
    """Group departments into (roots, {parent_uuid: [children]}), each
    level sorted by name for stable output.

    A department whose parent is missing from the set is treated as a
    root. Members of a parent cycle (which the CLI/API refuse to create,
    but may still appear via manual edits) end up reachable from no root;
    callers handle them with a visited-set walk over the full list.
    """
    by_uuid = {d.uuid: d for d in departments}
    roots, children = [], {}
    for department in sorted(departments, key=lambda d: d.name):
        if department.parent and department.parent in by_uuid:
            children.setdefault(department.parent, []).append(department)
        else:
            roots.append(department)
    return roots, children


def _department_tree_label(department, effective):
    """Rich-markup tree node: name, own tags, inherited-only tags ("+"),
    description."""
    own = department.network_access_tags or []
    inherited = sorted(effective[department.uuid] - set(own))
    label = f"[bold]{department.name}[/bold]"
    if own:
        label += f" [cyan]({', '.join(own)})[/cyan]"
    if inherited:
        label += f" [dim](+{', '.join(inherited)})[/dim]"
    if department.description:
        label += f" [dim]— {department.description}[/dim]"
    return label


def _add_department_branch(node, department, children, effective, visited):
    visited.add(department.uuid)
    branch = node.add(_department_tree_label(department, effective))
    for child in children.get(department.uuid, []):
        if child.uuid not in visited:
            _add_department_branch(branch, child, children, effective, visited)


def _department_node_dict(department, children, effective, visited):
    visited.add(department.uuid)
    return {
        "uuid": str(department.uuid),
        "name": department.name,
        "tags": list(department.network_access_tags or []),
        "effective_tags": sorted(effective[department.uuid]),
        "description": department.description or "",
        "children": [
            _department_node_dict(child, children, effective, visited)
            for child in children.get(department.uuid, [])
            if child.uuid not in visited
        ],
    }


def _print_department_tree(ctx, departments, effective):
    """Render the department hierarchy: rich guide-line tree for table
    format, nested objects with a `children` list for JSON. Cycle members
    are rendered as extra roots — same degrade-don't-hang stance as
    models.department_effective_tags."""
    roots, children = _department_children(departments)
    visited = set()

    def each_root():
        yield from roots
        # anything still unvisited can only be a cycle member
        for department in sorted(departments, key=lambda d: d.name):
            if department.uuid not in visited:
                yield department

    if ctx.obj.get("format", FORMAT_TABLE) == FORMAT_JSON:
        data = [
            _department_node_dict(department, children, effective, visited)
            for department in each_root()
        ]
        click.echo(json.dumps(data, indent=2))
    else:
        tree = rich_tree.Tree("departments", hide_root=True)
        for department in each_root():
            _add_department_branch(tree, department, children, effective, visited)
        CONSOLE.print(tree)


@cli.command("department-list")
@click.option(
    "--tree",
    "as_tree",
    is_flag=True,
    default=False,
    help="Render the department hierarchy as a tree "
    "(with --format json: nested objects with a children list)",
)
@click.pass_context
def department_list(ctx, as_tree):
    """List departments with their own and effective (inherited) tags."""
    _ensure_config(ctx)
    session_ctx = ctx.obj["session_ctx"]
    with session_ctx.session_manager() as session:
        departments = models.Department.objects.get_all(session=session)
        by_uuid = {d.uuid: d for d in departments}
        effective = models.department_effective_tags(departments)
        if as_tree:
            _print_department_tree(ctx, departments, effective)
            return
        columns = ["uuid", "name", "parent", "tags", "effective_tags", "description"]
        rows = [
            (
                str(d.uuid),
                d.name,
                by_uuid[d.parent].name if d.parent and d.parent in by_uuid else "-",
                ", ".join(d.network_access_tags) if d.network_access_tags else "-",
                ", ".join(sorted(effective[d.uuid])) if effective[d.uuid] else "-",
                d.description or "-",
            )
            for d in departments
        ]
        _print_output(ctx, columns, rows)


@cli.command("department-set-parent")
@click.argument("department")
@click.argument("parent")
@click.pass_context
def department_set_parent(ctx, department, parent):
    """Move a department under another parent (pass "" to make it a root)."""
    _ensure_config(ctx)
    session_ctx = ctx.obj["session_ctx"]
    with session_ctx.session_manager() as session:
        dept = _resolve_department(session, department)

        if not parent.strip():
            dept.parent = None
            parent_name = "(root)"
        else:
            parent_dept = _resolve_department(session, parent)
            if _department_creates_cycle(session, dept, parent_dept):
                CONSOLE.print(
                    f"[red]Error: making '{parent_dept.name}' the parent "
                    f"of '{dept.name}' would create a cycle.[/red]"
                )
                raise SystemExit(1)
            dept.parent = parent_dept.uuid
            parent_name = parent_dept.name

        dept.save(session=session)
        CONSOLE.print(
            f"Department {dept.name} ({dept.uuid}) parent set to {parent_name}"
        )


@cli.command("department-add-tag")
@click.argument("department")
@click.argument("tags")
@click.pass_context
def department_add_tag(ctx, department, tags):
    """Add network access tags to a department."""
    _ensure_config(ctx)
    session_ctx = ctx.obj["session_ctx"]
    with session_ctx.session_manager() as session:
        dept = _resolve_department(session, department)

        new_tags = [t.strip() for t in tags.split(",") if t.strip()]
        existing = list(dept.network_access_tags or [])
        added = [t for t in new_tags if t not in existing]
        dept.network_access_tags = existing + added
        dept.save(session=session)

        CONSOLE.print(
            f"Department {dept.name} ({dept.uuid}) tags added: {', '.join(added)}"
        )
        CONSOLE.print(f"Current tags: {', '.join(dept.network_access_tags)}")


@cli.command("department-remove-tag")
@click.argument("department")
@click.argument("tags")
@click.pass_context
def department_remove_tag(ctx, department, tags):
    """Remove network access tags from a department."""
    _ensure_config(ctx)
    session_ctx = ctx.obj["session_ctx"]
    with session_ctx.session_manager() as session:
        dept = _resolve_department(session, department)

        remove_tags = [t.strip() for t in tags.split(",") if t.strip()]
        existing = list(dept.network_access_tags or [])
        dept.network_access_tags = [t for t in existing if t not in remove_tags]
        dept.save(session=session)

        CONSOLE.print(
            f"Department {dept.name} ({dept.uuid}) "
            f"tags removed: {', '.join(remove_tags)}"
        )
        CONSOLE.print(f"Current tags: {', '.join(dept.network_access_tags) or '-'}")


@cli.command("department-delete")
@click.argument("department")
@click.pass_context
def department_delete(ctx, department):
    """Delete a department (refused while it has children or members)."""
    _ensure_config(ctx)
    session_ctx = ctx.obj["session_ctx"]
    with session_ctx.session_manager() as session:
        dept = _resolve_department(session, department)

        children = models.Department.objects.get_all(
            session=session, filters={"parent": dm_filters.EQ(str(dept.uuid))}
        )
        if children:
            names = ", ".join(c.name for c in children)
            CONSOLE.print(
                f"[red]Error: department has child departments: {names}. "
                f"Reparent or delete them first.[/red]"
            )
            raise SystemExit(1)

        members = models.AccountDepartment.objects.get_all(
            session=session, filters={"department": dm_filters.EQ(dept)}
        )
        if members:
            names = ", ".join(m.account.account_name for m in members)
            CONSOLE.print(
                f"[red]Error: department has member accounts: {names}. "
                f"Remove them first (account-department-remove).[/red]"
            )
            raise SystemExit(1)

        dept.delete(session=session)
        CONSOLE.print(f"Department {dept.name} ({dept.uuid}) deleted")


@cli.command("account-department-add")
@click.argument("account")
@click.argument("departments")
@click.pass_context
def account_department_add(ctx, account, departments):
    """Add an account to departments (comma-separated names or UUIDs)."""
    _ensure_config(ctx)
    session_ctx = ctx.obj["session_ctx"]
    with session_ctx.session_manager() as session:
        acc = _resolve_account(session, account)

        added = []
        for identifier in [d.strip() for d in departments.split(",") if d.strip()]:
            dept = _resolve_department(session, identifier)
            existing = models.AccountDepartment.objects.get_all(
                session=session,
                filters={
                    "account": dm_filters.EQ(acc),
                    "department": dm_filters.EQ(dept),
                },
            )
            if existing:
                continue
            models.AccountDepartment(account=acc, department=dept).save(session=session)
            added.append(dept.name)

        CONSOLE.print(
            f"Account {acc.account_name} ({acc.uuid}) "
            f"added to: {', '.join(added) or '(already a member everywhere)'}"
        )


@cli.command("account-department-remove")
@click.argument("account")
@click.argument("departments")
@click.pass_context
def account_department_remove(ctx, account, departments):
    """Remove an account from departments (comma-separated names or UUIDs)."""
    _ensure_config(ctx)
    session_ctx = ctx.obj["session_ctx"]
    with session_ctx.session_manager() as session:
        acc = _resolve_account(session, account)

        removed = []
        for identifier in [d.strip() for d in departments.split(",") if d.strip()]:
            dept = _resolve_department(session, identifier)
            links = models.AccountDepartment.objects.get_all(
                session=session,
                filters={
                    "account": dm_filters.EQ(acc),
                    "department": dm_filters.EQ(dept),
                },
            )
            for link in links:
                link.delete(session=session)
                removed.append(dept.name)

        CONSOLE.print(
            f"Account {acc.account_name} ({acc.uuid}) "
            f"removed from: {', '.join(removed) or '(was not a member)'}"
        )


# --- Service commands ---


@cli.command("service-create")
@click.argument("name", type=str.lower)
@click.option(
    "--subnets",
    default="",
    help="Comma-separated list of subnets (e.g. 10.0.0.0/8,172.16.0.0/12). "
    "Required unless --domains is given.",
)
@click.option(
    "--domains",
    default="",
    help="Comma-separated list of domains to resolve into an ipset "
    "(e.g. github.com,api.github.com). Required unless --subnets is given.",
)
@click.option(
    "--nexthop",
    default=None,
    help="Gateway IP of a separate proxy/router box; when set, traffic to "
    "this service's subnets/domains is routed via this nexthop instead of "
    "the VPN gateway's own default route (requires routing_enabled on the "
    "server agent)",
)
@click.option("--masquerade", is_flag=True, help="Masquerade traffic to this service")
@click.option(
    "--tags", default="", help="Comma-separated tags (e.g. finance,engineering)"
)
@click.option("--description", default="", help="Service description")
@click.option(
    "--kinds",
    default="",
    help="Comma-separated list of firewall kinds. "
    "Format: kind:type[,port-min-port] "
    "(e.g. 'any,tcp:80-443,udp:53' or empty for any)",
)
@click.pass_context
def service_create(
    ctx, name, subnets, domains, nexthop, masquerade, tags, description, kinds
):
    """Create a new service."""
    _ensure_config(ctx)
    session_ctx = ctx.obj["session_ctx"]
    with session_ctx.session_manager() as session:
        subnet_list = [
            netaddr.IPNetwork(s.strip()) for s in subnets.split(",") if s.strip()
        ]
        domain_list = [d.strip() for d in domains.split(",") if d.strip()]
        tag_list = [t.strip() for t in tags.split(",") if t.strip()]
        kind_list = _parse_kinds(kinds)

        kwargs = {}
        if kind_list:
            kwargs["kinds"] = kind_list
        if nexthop:
            kwargs["nexthop"] = netaddr.IPAddress(nexthop)

        service = models.Service(
            name=name,
            subnets=subnet_list,
            domains=domain_list,
            masquerade=masquerade,
            tags=tag_list,
            description=description,
            **kwargs,
        )
        service.save(session=session)

        CONSOLE.print(f"Service created with uuid: {service.uuid}")
        CONSOLE.print(f"Name: {service.name}")
        if service.subnets:
            CONSOLE.print(f"Subnets: {', '.join(str(s) for s in service.subnets)}")
        if service.domains:
            CONSOLE.print(f"Domains: {', '.join(service.domains)}")
        if service.nexthop:
            CONSOLE.print(f"Nexthop: {service.nexthop}")
        if service.masquerade:
            CONSOLE.print("Masquerade: enabled")
        if service.tags:
            CONSOLE.print(f"Tags: {', '.join(service.tags)}")
        if service.description:
            CONSOLE.print(f"Description: {service.description}")
        if kind_list:
            kinds_display = ", ".join(k.to_str() for k in service.kinds)
            CONSOLE.print(f"Kinds: {kinds_display}")


@cli.command("service-list")
@click.pass_context
def service_list(ctx):
    """List all services."""
    _ensure_config(ctx)
    session_ctx = ctx.obj["session_ctx"]
    with session_ctx.session_manager() as session:
        services = models.Service.objects.get_all(session=session)
        columns = [
            "uuid",
            "name",
            "subnets",
            "domains",
            "nexthop",
            "masquerade",
            "tags",
            "description",
            "kinds",
        ]
        rows = [
            (
                str(s.uuid),
                s.name,
                ", ".join(str(i) for i in s.subnets) if s.subnets else "-",
                ", ".join(s.domains) if s.domains else "-",
                str(s.nexthop) if s.nexthop else "-",
                s.masquerade,
                ", ".join(s.tags) if s.tags else "-",
                s.description or "-",
                ", ".join(k.to_str() for k in s.kinds) if s.kinds else "-",
            )
            for s in services
        ]
        _print_output(ctx, columns, rows)


@cli.command("service-reset")
@click.argument("service")
@click.option("--name", default=None, help="New service name")
@click.option(
    "--subnets",
    default=None,
    help="Comma-separated list of subnets (full overwrite)",
)
@click.option(
    "--domains",
    default=None,
    help="Comma-separated list of domains (full overwrite)",
)
@click.option(
    "--nexthop",
    default=None,
    help="Gateway IP to route this service's traffic via (pass an empty "
    "string to clear it back to normal routing)",
)
@click.option(
    "--masquerade/--no-masquerade", default=None, help="Set masquerade for this service"
)
@click.option("--tags", default=None, help="Comma-separated tags (full overwrite)")
@click.option("--description", default=None, help="Service description")
@click.option(
    "--kinds",
    default=None,
    help="Comma-separated list of firewall kinds (full overwrite). "
    "Format: kind:type[,port-min-port] "
    "(e.g. 'any,tcp:80-443,udp:53' or empty for any)",
)
@click.pass_context
def service_reset(
    ctx, service, name, subnets, domains, nexthop, masquerade, tags, description, kinds
):
    """Reset service fields (full overwrite for each specified option)."""
    _ensure_config(ctx)
    session_ctx = ctx.obj["session_ctx"]
    with session_ctx.session_manager() as session:
        service = _resolve_service(session, service)

        if name is not None:
            service.name = name
        if subnets is not None:
            service.subnets = [
                netaddr.IPNetwork(s.strip()) for s in subnets.split(",") if s.strip()
            ]
        if domains is not None:
            service.domains = [d.strip() for d in domains.split(",") if d.strip()]
        if nexthop is not None:
            service.nexthop = netaddr.IPAddress(nexthop) if nexthop.strip() else None
        if masquerade is not None:
            service.masquerade = masquerade
        if tags is not None:
            service.tags = [t.strip() for t in tags.split(",") if t.strip()]
        if description is not None:
            service.description = description
        if kinds is not None:
            service.kinds = _parse_kinds(kinds) or [firewall_kinds.FirewallKindAny()]

        service.save(session=session)

        CONSOLE.print(f"Service {service.name} ({service.uuid}) updated")
        CONSOLE.print(f"Subnets: {', '.join(str(i) for i in service.subnets) or '-'}")
        CONSOLE.print(f"Domains: {', '.join(service.domains) or '-'}")
        CONSOLE.print(f"Nexthop: {service.nexthop or '-'}")
        CONSOLE.print(f"Masquerade: {'enabled' if service.masquerade else 'disabled'}")
        CONSOLE.print(f"Tags: {', '.join(service.tags) or '(none)'}")
        if service.description:
            CONSOLE.print(f"Description: {service.description}")
        kinds_display = (
            ", ".join(k.to_str() for k in service.kinds) if service.kinds else "-"
        )
        CONSOLE.print(f"Kinds: {kinds_display}")


@cli.command("service-add-subnet")
@click.argument("service")
@click.argument("subnets")
@click.pass_context
def service_add_subnet(ctx, service, subnets):
    """Add subnets to a service."""
    _ensure_config(ctx)
    session_ctx = ctx.obj["session_ctx"]
    with session_ctx.session_manager() as session:
        service = _resolve_service(session, service)

        new_subnets = [
            netaddr.IPNetwork(s.strip()) for s in subnets.split(",") if s.strip()
        ]
        existing = list(service.subnets or [])
        added = [s for s in new_subnets if s not in existing]
        service.subnets = existing + added
        service.save(session=session)

        CONSOLE.print(
            f"Service {service.name} ({service.uuid}) "
            f"subnets added: {', '.join(str(s) for s in added)}"
        )
        CONSOLE.print(f"Current subnets: {', '.join(str(i) for i in service.subnets)}")


@cli.command("service-remove-subnet")
@click.argument("service")
@click.argument("subnets")
@click.pass_context
def service_remove_subnet(ctx, service, subnets):
    """Remove subnets from a service."""
    _ensure_config(ctx)
    session_ctx = ctx.obj["session_ctx"]
    with session_ctx.session_manager() as session:
        service = _resolve_service(session, service)

        remove_subnets = {
            netaddr.IPNetwork(s.strip()) for s in subnets.split(",") if s.strip()
        }
        existing = list(service.subnets or [])
        service.subnets = [s for s in existing if s not in remove_subnets]
        service.save(session=session)

        CONSOLE.print(
            f"Service {service.name} ({service.uuid}) "
            f"subnets removed: {', '.join(str(s) for s in remove_subnets)}"
        )
        CONSOLE.print(f"Current subnets: {', '.join(str(i) for i in service.subnets)}")


@cli.command("service-add-domain")
@click.argument("service")
@click.argument("domains")
@click.pass_context
def service_add_domain(ctx, service, domains):
    """Add domains to a service."""
    _ensure_config(ctx)
    session_ctx = ctx.obj["session_ctx"]
    with session_ctx.session_manager() as session:
        service = _resolve_service(session, service)

        new_domains = [d.strip() for d in domains.split(",") if d.strip()]
        existing = list(service.domains or [])
        added = [d for d in new_domains if d not in existing]
        service.domains = existing + added
        service.save(session=session)

        CONSOLE.print(
            f"Service {service.name} ({service.uuid}) domains added: {', '.join(added)}"
        )
        CONSOLE.print(f"Current domains: {', '.join(service.domains)}")


@cli.command("service-remove-domain")
@click.argument("service")
@click.argument("domains")
@click.pass_context
def service_remove_domain(ctx, service, domains):
    """Remove domains from a service."""
    _ensure_config(ctx)
    session_ctx = ctx.obj["session_ctx"]
    with session_ctx.session_manager() as session:
        service = _resolve_service(session, service)

        remove_domains = [d.strip() for d in domains.split(",") if d.strip()]
        existing = list(service.domains or [])
        service.domains = [d for d in existing if d not in remove_domains]
        service.save(session=session)

        CONSOLE.print(
            f"Service {service.name} ({service.uuid}) "
            f"domains removed: {', '.join(remove_domains)}"
        )
        CONSOLE.print(f"Current domains: {', '.join(service.domains) or '-'}")


@cli.command("service-set-nexthop")
@click.argument("service")
@click.argument("nexthop")
@click.pass_context
def service_set_nexthop(ctx, service, nexthop):
    """Route the service's traffic via a nexthop gateway IP (pass ""
    to clear it back to normal routing)."""
    _ensure_config(ctx)
    session_ctx = ctx.obj["session_ctx"]
    with session_ctx.session_manager() as session:
        service = _resolve_service(session, service)

        service.nexthop = netaddr.IPAddress(nexthop) if nexthop.strip() else None
        service.save(session=session)

        CONSOLE.print(
            f"Service {service.name} ({service.uuid}) nexthop set to "
            f"{service.nexthop or '(none — normal routing)'}"
        )


@cli.command("service-add-tag")
@click.argument("service")
@click.argument("tags")
@click.pass_context
def service_add_tag(ctx, service, tags):
    """Add tags to a service."""
    _ensure_config(ctx)
    session_ctx = ctx.obj["session_ctx"]
    with session_ctx.session_manager() as session:
        service = _resolve_service(session, service)

        new_tags = [t.strip() for t in tags.split(",") if t.strip()]
        existing = list(service.tags or [])
        added = [t for t in new_tags if t not in existing]
        service.tags = existing + added
        service.save(session=session)

        CONSOLE.print(
            f"Service {service.name} ({service.uuid}) tags added: {', '.join(added)}"
        )
        CONSOLE.print(f"Current tags: {', '.join(service.tags)}")


@cli.command("service-remove-tag")
@click.argument("service")
@click.argument("tags")
@click.pass_context
def service_remove_tag(ctx, service, tags):
    """Remove tags from a service."""
    _ensure_config(ctx)
    session_ctx = ctx.obj["session_ctx"]
    with session_ctx.session_manager() as session:
        service = _resolve_service(session, service)

        remove_tags = [t.strip() for t in tags.split(",") if t.strip()]
        existing = list(service.tags or [])
        service.tags = [t for t in existing if t not in remove_tags]
        service.save(session=session)

        CONSOLE.print(
            f"Service {service.name} ({service.uuid}) "
            f"tags removed: {', '.join(remove_tags)}"
        )
        CONSOLE.print(f"Current tags: {', '.join(service.tags)}")


@cli.command("service-add-kind")
@click.argument("service")
@click.argument("kinds")
@click.pass_context
def service_add_kind(ctx, service, kinds):
    """Add firewall kinds to a service."""
    _ensure_config(ctx)
    session_ctx = ctx.obj["session_ctx"]
    with session_ctx.session_manager() as session:
        service = _resolve_service(session, service)

        new_kinds = _parse_kinds(kinds)
        existing = list(service.kinds or [])
        added = [k for k in new_kinds if k not in existing]
        service.kinds = existing + added
        service.save(session=session)

        CONSOLE.print(
            f"Service {service.name} ({service.uuid}) "
            f"kinds added: {', '.join(k.to_str() for k in added)}"
        )
        kinds_display = ", ".join(k.to_str() for k in service.kinds)
        CONSOLE.print(f"Current kinds: {kinds_display}")


@cli.command("service-remove-kind")
@click.argument("service")
@click.argument("kinds")
@click.pass_context
def service_remove_kind(ctx, service, kinds):
    """Remove firewall kinds from a service."""
    _ensure_config(ctx)
    session_ctx = ctx.obj["session_ctx"]
    with session_ctx.session_manager() as session:
        service = _resolve_service(session, service)

        remove_kinds = _parse_kinds(kinds)
        existing = list(service.kinds or [])
        service.kinds = [k for k in existing if k not in remove_kinds]
        service.save(session=session)

        CONSOLE.print(
            f"Service {service.name} ({service.uuid}) "
            f"kinds removed: {', '.join(k.to_str() for k in remove_kinds)}"
        )
        kinds_display = (
            ", ".join(k.to_str() for k in service.kinds) if service.kinds else "-"
        )
        CONSOLE.print(f"Current kinds: {kinds_display}")


@cli.command("service-delete")
@click.argument("service")
@click.pass_context
def service_delete(ctx, service):
    """Delete a service."""
    _ensure_config(ctx)
    session_ctx = ctx.obj["session_ctx"]
    with session_ctx.session_manager() as session:
        service = _resolve_service(session, service)
        service.delete(session=session)

        CONSOLE.print(f"Service {service.name} ({service.uuid}) deleted")


def main():
    cli()


if __name__ == "__main__":
    main()
