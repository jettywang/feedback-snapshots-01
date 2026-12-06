"""Same basename as beta_chain/common.py; deliberately different bytes."""

COMMON_MODULE_ID = "common.py@alpha"
ALPHA_COMMON_PAYLOAD = "ALPHA_COMMON_PAYLOAD_BYTES_0001"

def alpha_value() -> str:
    return ALPHA_COMMON_PAYLOAD
