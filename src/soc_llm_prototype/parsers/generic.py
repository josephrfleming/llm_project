from soc_llm_prototype.evidence import Evidence, build_evidence


def parse_generic_evidence(record: dict) -> Evidence:
    return build_evidence(record, parser="generic")
