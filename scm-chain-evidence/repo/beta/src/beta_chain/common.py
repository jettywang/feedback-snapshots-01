"""Same basename as alpha_chain/common.py; deliberately different bytes."""

COMMON_MODULE_ID = "common.py@beta"
BETA_COMMON_PAYLOAD = "BETA_COMMON_PAYLOAD_BYTES_0002"

def beta_value() -> str:
    return BETA_COMMON_PAYLOAD
