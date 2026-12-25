
import os
import re
import sys
import time
import random
import smtplib
import uuid

from email.message import EmailMessage
from email.utils import parsedate_to_datetime
from datetime import datetime, timezone

import oci


# ============================================================
# CONFIGURATION HELPERS
# ============================================================

IN_GITHUB = os.environ.get("GITHUB_ACTIONS") == "true"


def redact(text):
    text = str(text)

    patterns = [
        (r"ocid1\.[A-Za-z0-9._-]+", "ocid1.***"),
        (r"\b\d{1,3}(?:\.\d{1,3}){3}\b", "x.x.x.x"),
        (r"[\w.+-]+@[\w-]+\.[\w.-]+", "***@***"),
        (r"https?://\S+", "[url]"),
        (r"-----BEGIN[\s\S]*?-----END[^-]*-----", "[private key]"),
    ]

    for pattern, replacement in patterns:
        text = re.sub(pattern, replacement, text)

    return text


def log(message):
    print(
        f"[{time.strftime('%H:%M:%S')}] {redact(message)}",
        flush=True,
    )


def fail(message):
    log(f"ERROR: {message}")
    sys.exit(1)


def mask(value):
    if IN_GITHUB and value:
        print(f"::add-mask::{value}", flush=True)


def env(name, default=None, required=False):
    value = os.environ.get(name, "").strip()

    if not value:
        if required:
            fail(f"Missing required setting: {name}")
        return default

    return value


def set_github_output(key, value):
    path = os.environ.get("GITHUB_OUTPUT")

    if path:
        with open(path, "a", encoding="utf-8") as file:
            file.write(f"{key}={value}\n")


def set_status(done, state):
    set_github_output("done", "true" if done else "false")
    set_github_output("instance_state", state)


# ============================================================
# OCI AUTHENTICATION
# ============================================================

TENANCY = env("OCI_TENANCY_OCID", required=True)

OCI_CONFIG = {
    "user": env("OCI_USER_OCID", required=True),
    "tenancy": TENANCY,
    "fingerprint": env("OCI_FINGERPRINT", required=True),
    "key_content": env("OCI_PRIVATE_KEY", required=True),
    "region": env("OCI_REGION", "ap-hyderabad-1"),
}

if env("OCI_KEY_PASSPHRASE"):
    OCI_CONFIG["pass_phrase"] = env("OCI_KEY_PASSPHRASE")

COMPARTMENT = env("OCI_COMPARTMENT_OCID", TENANCY)

SSH_PUBLIC_KEY = env("SSH_PUBLIC_KEY", required=True)

if (
    "PRIVATE KEY" in SSH_PUBLIC_KEY
    or not SSH_PUBLIC_KEY.startswith(("ssh-", "ecdsa-"))
):
    fail("SSH_PUBLIC_KEY must contain a valid public key.")

SUBNET_OCID = env("OCI_SUBNET_OCID")
IMAGE_OCID = env("OCI_IMAGE_OCID")
AVAILABILITY_DOMAIN = env("OCI_AVAILABILITY_DOMAIN")


# ============================================================
# STRICT SERVER CONFIGURATION
# ============================================================

SHAPE = "VM.Standard.A1.Flex"

OCPUS = 2.0
MEMORY_GB = 12.0

BOOT_VOLUME_GB = int(env("BOOT_VOLUME_GB", "100"))

DISPLAY_NAME = env("DISPLAY_NAME", "free-arm-server")

OS_NAME = "Canonical Ubuntu"
OS_VERSION = "24.04"

RETRY_INTERVAL = max(
    120,
    int(env("RETRY_INTERVAL_SECONDS", "120"))
)

RUN_MINUTES = float(env("RUN_MINUTES", "20"))

MAX_BACKOFF = 900

NO_RETRY = oci.retry.NoneRetryStrategy()


# ============================================================
# EMAIL CONFIGURATION
# ============================================================

SMTP_HOST = env("SMTP_HOST", "smtp.gmail.com")
SMTP_PORT = int(env("SMTP_PORT", "465"))

SMTP_USER = env("SMTP_USER")
SMTP_PASS = env("SMTP_PASS")
EMAIL_TO = env("EMAIL_TO", SMTP_USER)


def send_email(subject, body):

    if not (SMTP_USER and SMTP_PASS and EMAIL_TO):
        log("Email configuration is incomplete.")
        return False

    message = EmailMessage()

    message["Subject"] = subject
    message["From"] = SMTP_USER
    message["To"] = EMAIL_TO

    message.set_content(body)

    try:

        if SMTP_PORT == 465:

            with smtplib.SMTP_SSL(
                SMTP_HOST,
                SMTP_PORT,
                timeout=30
            ) as smtp:

                smtp.login(SMTP_USER, SMTP_PASS)
                smtp.send_message(message)

        else:

            with smtplib.SMTP(
                SMTP_HOST,
                SMTP_PORT,
                timeout=30
            ) as smtp:

                smtp.starttls()
                smtp.login(SMTP_USER, SMTP_PASS)
                smtp.send_message(message)

        log("PASS: Email accepted by SMTP server.")

        return True

    except Exception as error:

        log(f"Email failed: {type(error).__name__}")

        return False


# ============================================================
# EXISTING INSTANCE VERIFICATION
# ============================================================

def find_existing_instance(compute):

    instances = oci.pagination.list_call_get_all_results(
        compute.list_instances,
        compartment_id=COMPARTMENT,
        display_name=DISPLAY_NAME,
    ).data

    active = [
        instance
        for instance in instances
        if instance.lifecycle_state not in (
            "TERMINATED",
            "TERMINATING",
        )
    ]

    if len(active) > 1:
        fail("Multiple matching instances found. Check OCI console.")

    return active[0] if active else None


def verify_instance_shape(instance):

    config = instance.shape_config

    return (
        instance.shape == SHAPE
        and config is not None
        and float(config.ocpus) == OCPUS
        and float(config.memory_in_gbs) == MEMORY_GB
    )


# ============================================================
# AVAILABILITY DOMAIN
# ============================================================

def pick_availability_domain(identity):

    if AVAILABILITY_DOMAIN:
        return AVAILABILITY_DOMAIN

    domains = identity.list_availability_domains(
        compartment_id=TENANCY
    ).data

    if not domains:
        fail("No availability domain found.")

    domain = domains[0].name

    mask(domain)

    log("PASS: Availability domain detected.")

    return domain


# ============================================================
# NETWORK CONFIGURATION
# ============================================================

def has_internet_route(network, route_table_id):

    try:

        rules = network.get_route_table(
            route_table_id
        ).data.route_rules or []

        return any(
            rule.network_entity_id
            and rule.network_entity_id.startswith(
                "ocid1.internetgateway"
            )
            and rule.destination == "0.0.0.0/0"
            for rule in rules
        )

    except oci.exceptions.ServiceError:
        return False


def pick_subnet(network, availability_domain):

    if SUBNET_OCID:
        return SUBNET_OCID

    subnets = oci.pagination.list_call_get_all_results(
        network.list_subnets,
        compartment_id=COMPARTMENT,
        lifecycle_state="AVAILABLE",
    ).data

    usable = [
        subnet
        for subnet in subnets
        if not subnet.prohibit_public_ip_on_vnic
        and subnet.availability_domain in (
            None,
            availability_domain,
        )
        and has_internet_route(
            network,
            subnet.route_table_id
        )
    ]

    if not usable:
        fail("No internet-connected public subnet found.")

    log("PASS: Internet-connected public subnet detected.")

    return usable[0].id


# ============================================================
# UBUNTU IMAGE
# ============================================================

def pick_image(compute):

    if IMAGE_OCID:
        return IMAGE_OCID

    images = compute.list_images(
        compartment_id=COMPARTMENT,
        operating_system=OS_NAME,
        operating_system_version=OS_VERSION,
        shape=SHAPE,
        sort_by="TIMECREATED",
        sort_order="DESC",
    ).data

    preferred = [
        image
        for image in images
        if "minimal" not in image.display_name.lower()
        and "gpu" not in image.display_name.lower()
    ]

    available = preferred or images

    if not available:
        fail("Compatible Ubuntu 24.04 image not found.")

    image = available[0]

    log(f"PASS: Using image {image.display_name}")

    return image.id


# ============================================================
# PUBLIC IP DETECTION
# ============================================================

def public_ip_of(compute, network, instance_id):

    attachments = oci.pagination.list_call_get_all_results(
        compute.list_vnic_attachments,
        compartment_id=COMPARTMENT,
        instance_id=instance_id,
    ).data

    for attachment in attachments:

        if attachment.lifecycle_state == "ATTACHED":

            vnic = network.get_vnic(
                attachment.vnic_id
            ).data

            if vnic.public_ip:

                mask(vnic.public_ip)

                return vnic.public_ip

    return None


# ============================================================
# INSTANCE READINESS
# ============================================================

def wait_until_ready(
    compute,
    network,
    instance_id,
    timeout=480
):

    deadline = time.monotonic() + timeout

    state = "UNKNOWN"

    while time.monotonic() < deadline:

        instance = compute.get_instance(
            instance_id
        ).data

        state = instance.lifecycle_state

        if state in ("TERMINATED", "TERMINATING"):

            log(f"Instance state: {state}")

            return state, None

        if state == "RUNNING":

            ip = public_ip_of(
                compute,
                network,
                instance_id
            )

            if ip:
                return state, ip

        if state == "STOPPED":
            return state, None

        log(f"Waiting for readiness: {state}")

        time.sleep(20)

    return state, None


# ============================================================
# SUCCESS VERIFICATION AND NOTIFICATION
# ============================================================

def finalize_instance(compute, network, instance):

    mask(instance.id)

    if not verify_instance_shape(instance):

        set_status(False, "SHAPE_MISMATCH")

        fail("Existing instance does not match 2 OCPU / 12 GB.")

    state, public_ip = wait_until_ready(
        compute,
        network,
        instance.id
    )

    if state != "RUNNING" or not public_ip:

        set_status(False, state)

        log("Instance readiness not confirmed.")
        log("Next scheduled run will check again.")

        return

    log("PASS: Instance is RUNNING.")
    log("PASS: 2 OCPU / 12 GB verified.")
    log("PASS: Public IP assigned.")

    email_sent = send_email(
        "SUCCESS - Oracle Cloud A1 Server Ready",
        (
            "Your Oracle Cloud server is ready.\n\n"
            f"Name: {DISPLAY_NAME}\n"
            f"Region: {OCI_CONFIG['region']}\n"
            f"Shape: {SHAPE}\n"
            f"CPU: {OCPUS:g} OCPU\n"
            f"RAM: {MEMORY_GB:g} GB\n"
            f"Requested boot volume: {BOOT_VOLUME_GB} GB\n"
            f"Requested OS: Ubuntu {OS_VERSION}\n"
            f"State: {state}\n"
            f"Public IP: {public_ip}\n"
            f"Instance OCID: {instance.id}\n\n"
            "SSH connection:\n"
            f"ssh -i <your-private-key> ubuntu@{public_ip}\n\n"
            "Automatic provisioning will stop after this notification."
        ),
    )

    if not email_sent:

        set_status(False, "RUNNING")

        log("Server exists, but email submission failed.")
        log("Next run will retry notification, not create another server.")

        return

    set_status(True, "RUNNING")

    log("======================================")
    log("SUCCESS: REQUIRED OCI SERVER OBTAINED")
    log("CPU: 2 OCPU")
    log("RAM: 12 GB")
    log("STATE: RUNNING")
    log("EMAIL: ACCEPTED")
    log("WORKFLOW READY FOR AUTOMATIC DISABLE")
    log("======================================")


# ============================================================
# RATE LIMIT HANDLING
# ============================================================

def retry_after_seconds(error):

    headers = getattr(error, "headers", {}) or {}

    value = next(
        (
            v for k, v in headers.items()
            if str(k).lower() == "retry-after"
        ),
        None
    )

    if not value:
        return 0

    try:
        return max(0, float(value))

    except (TypeError, ValueError):

        try:

            retry_time = parsedate_to_datetime(value)

            if retry_time.tzinfo is None:
                retry_time = retry_time.replace(
                    tzinfo=timezone.utc
                )

            return max(
                0,
                (
                    retry_time
                    - datetime.now(timezone.utc)
                ).total_seconds()
            )

        except Exception:
            return 0


def is_capacity_error(error):

    message = (
        f"{error.code} {error.message}"
    ).lower()

    return (
        "out of host capacity" in message
        or "out of capacity" in message
        or "insufficient capacity" in message
    )


def describe_error(error):

    return redact(
        f"HTTP {error.status} "
        f"{error.code}: {error.message}"
    )


# ============================================================
# MAIN PROVISIONING ENGINE
# ============================================================

def run():

    set_status(False, "NOT_CREATED")

    log("======================================")
    log("OCI A1 AUTOMATIC PROVISIONING")
    log("======================================")
    log(f"Region: {OCI_CONFIG['region']}")
    log(f"Shape: {SHAPE}")
    log("CPU: 2 OCPU")
    log("RAM: 12 GB")
    log(f"Boot volume: {BOOT_VOLUME_GB} GB")
    log(f"Runtime: {RUN_MINUTES:g} minutes")
    log(f"Retry interval: {RETRY_INTERVAL} seconds")
    log("Smaller server fallback: DISABLED")

    identity = oci.identity.IdentityClient(
        OCI_CONFIG
    )

    compute = oci.core.ComputeClient(
        OCI_CONFIG
    )

    network = oci.core.VirtualNetworkClient(
        OCI_CONFIG
    )

    existing = find_existing_instance(compute)

    if existing:

        log("Existing instance detected.")
        log("Duplicate provisioning prevented.")

        finalize_instance(
            compute,
            network,
            existing
        )

        return

    availability_domain = pick_availability_domain(
        identity
    )

    subnet_id = pick_subnet(
        network,
        availability_domain
    )

    image_id = pick_image(compute)

    deadline = (
        time.monotonic() + RUN_MINUTES * 60
    )

    attempt = 0
    rate_limit_hits = 0

    while time.monotonic() < deadline:

        attempt += 1

        existing = find_existing_instance(compute)

        if existing:

            log("Existing instance detected during retry.")

            finalize_instance(
                compute,
                network,
                existing
            )

            return

        log(f"Attempt #{attempt}: 2 OCPU / 12 GB")

        details = oci.core.models.LaunchInstanceDetails(

            compartment_id=COMPARTMENT,

            availability_domain=availability_domain,

            display_name=DISPLAY_NAME,

            shape=SHAPE,

            shape_config=(
                oci.core.models.LaunchInstanceShapeConfigDetails(
                    ocpus=OCPUS,
                    memory_in_gbs=MEMORY_GB,
                )
            ),

            source_details=(
                oci.core.models.InstanceSourceViaImageDetails(
                    image_id=image_id,
                    boot_volume_size_in_gbs=BOOT_VOLUME_GB,
                )
            ),

            create_vnic_details=(
                oci.core.models.CreateVnicDetails(
                    subnet_id=subnet_id,
                    assign_public_ip=True,
                )
            ),

            metadata={
                "ssh_authorized_keys": SSH_PUBLIC_KEY
            },

        )

        try:

            instance = compute.launch_instance(
                details,
                opc_retry_token=str(uuid.uuid4()),
                retry_strategy=NO_RETRY,
            ).data

        except oci.exceptions.ServiceError as error:

            if error.status == 429:

                rate_limit_hits += 1

                exponential_delay = min(
                    MAX_BACKOFF,
                    RETRY_INTERVAL
                    * (2 ** min(rate_limit_hits, 5))
                )

                wait = max(
                    exponential_delay,
                    retry_after_seconds(error)
                ) + random.uniform(5, 30)

                set_status(False, "RATE_LIMITED")

                log("HTTP 429: Oracle API rate limited.")
                log(f"Backing off for {int(wait)} seconds.")

            elif is_capacity_error(error):

                rate_limit_hits = 0

                wait = (
                    RETRY_INTERVAL
                    + random.uniform(5, 30)
                )

                set_status(False, "NO_CAPACITY")

                log("Oracle reports out of host capacity.")
                log(f"Next attempt in {int(wait)} seconds.")

            elif error.code in (
                "LimitExceeded",
                "QuotaExceeded",
            ):

                set_status(False, "LIMIT_EXCEEDED")

                fail(
                    "OCI service limit exceeded. "
                    "Check tenancy quota in the OCI console."
                )

            else:

                set_status(False, "API_ERROR")

                fail(describe_error(error))

            if time.monotonic() + wait >= deadline:

                log("Retry delay exceeds current run window.")
                log("Workflow remains enabled.")
                log("Next scheduled run will retry.")

                return

            time.sleep(wait)

            continue

        except Exception as error:

            set_status(False, "LAUNCH_UNCERTAIN")

            log(
                "Launch response uncertain: "
                f"{type(error).__name__}"
            )

            log(
                "Stopping this run to avoid duplicate creation."
            )

            log(
                "Next scheduled run will check existing instances."
            )

            return

        log("PASS: Oracle accepted the launch request.")

        finalize_instance(
            compute,
            network,
            instance
        )

        return

    log("======================================")
    log(f"Attempts completed: {attempt}")
    log("Server allocation not confirmed.")
    log("Workflow remains enabled.")
    log("Next scheduled run will retry.")
    log("======================================")


# ============================================================
# APPLICATION ENTRY POINT
# ============================================================

def main():

    try:

        run()

    except oci.exceptions.ServiceError as error:

        set_status(False, "API_ERROR")

        fail(describe_error(error))

    except oci.exceptions.InvalidConfig:

        set_status(False, "INVALID_CONFIG")

        fail("Invalid OCI configuration. Check repository secrets.")

    except Exception as error:

        set_status(False, "ERROR")

        fail(f"Unexpected error: {type(error).__name__}")


if __name__ == "__main__":
    main()
