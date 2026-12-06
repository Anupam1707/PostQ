"""Domain-specific exceptions.  Callers can handle these without coupling to a backend."""


class CyphraError(Exception):
    """Base class for all expected Cyphra failures."""


class ConfigurationError(CyphraError):
    """The deployment is missing a required security configuration."""


class DependencyUnavailableError(ConfigurationError):
    """A mandatory cryptographic or encrypted-storage backend is unavailable."""


class CryptoError(CyphraError):
    """An invalid key, malformed envelope, or cryptographic verification failure."""


class InvalidKeyMaterial(CryptoError):
    """Key material failed validation."""


class SignatureVerificationError(CryptoError):
    """A signature or authenticated identity binding could not be verified."""


class EnvelopeError(CryptoError):
    """An encrypted envelope is malformed or uses an unsupported suite."""


class MessageAuthenticationError(EnvelopeError):
    """Authenticated encryption failed."""


class ContextMismatchError(MessageAuthenticationError):
    """The caller supplied a different application context than the sealer."""


class ReplayDetectedError(EnvelopeError):
    """A message identifier has already been accepted or a message is expired."""


class TrustRequiredError(CryptoError):
    """The caller must explicitly approve a contact's verified fingerprint."""


class BrokerError(CyphraError):
    """A relay protocol or connection failure."""


class RecipientUnavailableError(BrokerError):
    """The relay intentionally does not queue messages for offline recipients."""
