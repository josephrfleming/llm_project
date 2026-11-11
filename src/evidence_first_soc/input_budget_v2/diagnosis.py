"""Reproducible offline counts, explicit estimates, and representation-only attribution."""
from collections import Counter
from importlib.metadata import version
from math import ceil
from pathlib import Path
import json

from mistral_common.tokens.tokenizers.mistral import MistralTokenizer
from mistral_common.protocol.instruct.request import ChatCompletionRequest
from evidence_first_soc.local_pilot.preflight import file_hash
from evidence_first_soc.local_pilot.tokenization import TOKENIZER_SHA256, TOKENIZER_URL
from evidence_first_soc.model_eval.packet import canonical

INPUT_CEILING = 12000
OUTPUT_CEILING = 2000
MARGIN_PERCENT = 20
MARGIN_FIXED = 512
CATEGORIES = ('task/instructions', 'schema', 'observations/events', 'entities',
              'hard relations', 'soft relations', 'candidate signals', 'hypotheses',
              'provenance', 'raw literals', 'raw source context', 'evidence-reference map', 'other')


class CounterV2:
    def __init__(self, tokenizer_path=Path('build/phase4b/tekken.json')):
        if version('mistral-common') != '1.11.3' or file_hash(tokenizer_path) != TOKENIZER_SHA256:
            raise ValueError('pinned tokenizer or package mismatch')
        self.chat = MistralTokenizer.from_file(str(tokenizer_path))
        self.text = self.chat.instruct_tokenizer.tokenizer

    def tokens(self, text):
        return self.text.encode(text, bos=False, eos=False)

    def count(self, text):
        return len(self.tokens(text))

    def json_count(self, obj):
        return self.count(canonical(obj).decode())

    def request(self, body):
        chat = len(self.chat.encode_chat_completion(ChatCompletionRequest(messages=body['messages'])).tokens)
        schema = self.json_count(body['response_format'])
        wire = self.json_count(body)
        base = max(chat + schema, wire)
        margin = ceil(base * MARGIN_PERCENT / 100) + MARGIN_FIXED
        return dict(case_content_tokens=self.count(body['messages'][1]['content']),
                    task_instruction_tokens=self.count(body['messages'][0]['content']),
                    schema_tokens=schema, messages_with_chat_framing_tokens=chat,
                    complete_serialized_request_tokens=wire, estimation_base_tokens=base,
                    conservative_safety_margin_tokens=margin,
                    estimated_reserved_input_tokens=base+margin,
                    configured_maximum_output_tokens=OUTPUT_CEILING,
                    estimated_total_context_requirement=base+margin+OUTPUT_CEILING,
                    serialized_request_over_12000=wire>INPUT_CEILING,
                    messages_definitely_over_12000=chat>INPUT_CEILING,
                    estimated_input_over_12000=base+margin>INPUT_CEILING)

    def attribution(self, value):
        """Exact token inventory; approximate labels by token byte overlap, not deletion."""
        chunks, labels, duplicates = [], [], []
        seen = set()

        def category(path):
            if 'task' in path: return 'task/instructions'
            if 'source_reference_map' in path: return 'evidence-reference map'
            if any(k in path for k in ('provenance','raw_reference','derivation')): return 'provenance'
            if 'raw_disclosures' in path:
                return 'raw literals' if 'value' in path else 'raw source context'
            if 'entities' in path or 'unresolved_identity' in path: return 'entities'
            if 'hard_relations' in path: return 'hard relations'
            if 'soft_relations' in path: return 'soft relations'
            if 'deterministic_candidate_signals' in path: return 'candidate signals'
            if 'current_hypotheses' in path: return 'hypotheses'
            if 'observed_events' in path:
                return 'raw literals' if 'facts' in path and 'value' in path else 'observations/events'
            return 'other'

        def emit(data, path, repeated):
            chunks.append(data)
            labels.extend([category(path)]*len(data))
            duplicates.extend([repeated]*len(data))

        def walk(obj, path=(), repeated=False):
            blob = canonical(obj)
            eligible = isinstance(obj,(dict,list,str)) and len(blob)>=24
            repeated = repeated or (eligible and blob in seen)
            if eligible: seen.add(blob)
            if isinstance(obj, dict):
                emit(b'{',path,repeated)
                for i,(key,child) in enumerate(sorted(obj.items())):
                    if i: emit(b',',path,repeated)
                    emit(canonical(key)+b':',path+(key,),repeated)
                    walk(child,path+(key,),repeated)
                emit(b'}',path,repeated)
            elif isinstance(obj,list):
                emit(b'[',path,repeated)
                for i,child in enumerate(obj):
                    if i: emit(b',',path,repeated)
                    walk(child,path+(i,),repeated)
                emit(b']',path,repeated)
            else:
                emit(blob,path,repeated)

        walk(value)
        data=b''.join(chunks)
        assert data==canonical(value)
        totals=Counter({k:0 for k in CATEGORIES})
        offset=0
        repeated_tokens=0
        pieces=[]
        for token in self.tokens(data.decode()):
            piece=self.text.id_to_byte_piece(token)
            pieces.append(piece)
            end=offset+len(piece)
            weights=Counter(labels[offset:end])
            label=sorted(weights,key=lambda x:(-weights[x],x))[0]
            totals[label]+=1
            if sum(duplicates[offset:end])*2>=len(piece): repeated_tokens+=1
            offset=end
        assert b''.join(pieces)==data
        return dict(category_tokens=dict(totals), case_content_tokens=sum(totals.values()),
                    repeated_duplicated_material_tokens_overlay=repeated_tokens,
                    method='Canonical content token inventory, majority byte-overlap category attribution. Repetition is an overlapping overlay of exact JSON values >=24 bytes, not an additional additive category and not permission to delete evidence occurrences.')

    def literal_exposure(self, packet, visible_content):
        values={canonical(f['value']).decode() for e in packet['observed_events']
                for f in e['facts'].values() if f['influenceability']=='ATTACKER_INFLUENCEABLE'}
        return dict(attacker_influenceable_literal_tokens=sum(self.count(v)*visible_content.count(v) for v in values),
                    unique_attacker_literal_value_tokens=sum(self.count(v) for v in values),
                    unique_attacker_literal_values=len(values),
                    method='Sum of individually tokenized distinct attacker-labeled JSON scalar literals multiplied by exact scalar-text occurrences in model-visible case content. Includes repeated occurrences; excludes labels/escaped wire syntax and is an approximate direct-literal exposure measure, not a security score or exhaustive derived-field taint count.')


def method_record():
    return dict(tokenizer_url=TOKENIZER_URL,tokenizer_sha256=TOKENIZER_SHA256,
                package='mistral-common==1.11.3',
                exact_offline_fields=['case_content_tokens','task_instruction_tokens','schema_tokens',
                                      'messages_with_chat_framing_tokens','complete_serialized_request_tokens'],
                provider_tokenization_exact=False,
                complete_request_scope='Exact tokenization of canonical HTTP JSON body as text, not the provider internal prompt. Includes outer JSON escaping, configuration and schema.',
                component_scope='Case content = user message content; instructions = system message; schema = entire response_format object. Components are independently tokenized and are not additive to wire tokenization.',
                conservative_estimate='ceil(1.20 * max(chat_message_tokens + response_format_tokens, canonical_HTTP_body_tokens)) + 512',
                margin_percent=MARGIN_PERCENT,margin_fixed_tokens=MARGIN_FIXED,
                margin_basis='20% multiplicative headroom plus 512 framing/injection tokens covers substantial uncertainty; an engineering reservation, not a mathematically certified bound on undocumented server behavior. Apply identically to every original/compacted development/evaluation request, without case-specific adjustment.',
                context_requirement='estimated_reserved_input_tokens + 2000',
                project_local_class_evidence_budget=INPUT_CEILING,output_ceiling=OUTPUT_CEILING)
