from celery import shared_task

from .revocation import refresh_revocation_list


@shared_task(name="issuer.devices.refresh_attestation_status")
def refresh_attestation_status() -> int:
    """Refreshes Google's attestation revocation list (scheduled by beat)."""
    return refresh_revocation_list()
