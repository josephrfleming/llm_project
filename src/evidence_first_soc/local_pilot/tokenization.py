"""Offline message-token lower bound, deliberately excluding unknown server schema overhead."""
import json
from importlib.metadata import version
from pathlib import Path
from .preflight import prepare_artifacts, file_hash, MODEL

TOKENIZER_SHA256 = '600bb27946565481ecf51ba8aee252e49b9a68507866080ac9c30185bb312843'
TOKENIZER_URL = 'https://huggingface.co/mistralai/Ministral-3-8B-Instruct-2512/resolve/5b26027e7b19eeb4b7352e1fed3926375dd2cb4d/tekken.json'


def inspect_tokens(path=Path('build/phase4b/tekken.json')):
    from mistral_common.tokens.tokenizers.mistral import MistralTokenizer
    from mistral_common.protocol.instruct.request import ChatCompletionRequest
    if version('mistral-common') != '1.11.3' or file_hash(path) != TOKENIZER_SHA256:
        raise ValueError('tokenizer/package mismatch')
    tokenizer = MistralTokenizer.from_file(str(path))
    artifacts, _, attempts, _ = prepare_artifacts()
    rows = []
    for attempt in attempts:
        body = json.loads(artifacts[attempt['request_path']])
        count = len(tokenizer.encode_chat_completion(ChatCompletionRequest(messages=body['messages'])).tokens)
        rows.append({**attempt, 'message_tokens_lower_bound': count, 'exceeds_input_ceiling': count > 12000})
    return dict(model=MODEL, tokenizer_url=TOKENIZER_URL, tokenizer_sha256=TOKENIZER_SHA256,
                package='mistral-common==1.11.3', input_ceiling=12000, attempts=rows,
                count_scope='Messages plus local chat framing only. Server JSON-schema injection/overhead is unknown; these are not certified total billable input counts.',
                input_feasibility='BLOCKED_INPUT_CEILING',
                all_attempts_fit=False, total_input_bound_certified=False,
                live_gate='Reject entire pilot before any call; do not skip, truncate, compress, substitute cases, or raise frozen ceilings.')


if __name__ == '__main__':
    from .preflight import canonical
    print(canonical(inspect_tokens()).decode())
