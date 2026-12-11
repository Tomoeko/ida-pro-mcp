"""Bound retained output memory without changing downloadable results."""

from contextlib import contextmanager
import json
import weakref

from .. import rpc
from ..framework import test


@contextmanager
def small_output_cache(*, budget=100, entries=100):
    saved = (rpc._output_cache, rpc._output_cache_bytes,
             rpc.OUTPUT_CACHE_MAX_BYTES, rpc.OUTPUT_CACHE_MAX_SIZE)
    rpc._output_cache, rpc._output_cache_bytes = {}, 0
    rpc.OUTPUT_CACHE_MAX_BYTES, rpc.OUTPUT_CACHE_MAX_SIZE = budget, entries
    try:
        yield
    finally:
        (rpc._output_cache, rpc._output_cache_bytes,
         rpc.OUTPUT_CACHE_MAX_BYTES, rpc.OUTPUT_CACHE_MAX_SIZE) = saved


@test()
def test_output_cache_evicts_by_bytes_and_preserves_json():
    """Evict the oldest payloads by bytes, including UTF-8 string contents."""
    with small_output_cache(budget=100):
        for index in range(20):
            value = {"code": "\u2603" * 10, "index": index}
            assert rpc._cache_output(str(index), json.dumps(value, ensure_ascii=False))
        assert rpc.get_cached_output("0") is None
        assert rpc.get_cached_output("19") == {"code": "\u2603" * 10, "index": 19}
        assert rpc._output_cache_bytes == sum(map(len, rpc._output_cache.values()))
        assert rpc._output_cache_bytes <= 100


@test()
def test_output_cache_does_not_retain_mutable_result_objects():
    """Keep a JSON snapshot without retaining the original result graph."""
    class Result(dict):
        pass

    with small_output_cache():
        original = Result(code=["original"])
        reference = weakref.ref(original)
        assert rpc._cache_output("result", json.dumps(original))
        original["code"].append("changed")
        assert rpc.get_cached_output("result") == {"code": ["original"]}
        del original
        assert reference() is None


@test()
def test_output_cache_replacement_and_entry_limit():
    """Replacing an ID updates accounting; the entry cap still bounds small results."""
    with small_output_cache(budget=1000, entries=2):
        assert rpc._cache_output("same", json.dumps("older result"))
        assert rpc._cache_output("same", json.dumps("new"))
        assert rpc._output_cache_bytes == len(json.dumps("new").encode("utf-8"))
        assert rpc._cache_output("next", "null")
        assert rpc._cache_output("last", "false")
        assert rpc.get_cached_output("same") is None
        assert len(rpc._output_cache) == 2


@test()
def test_output_cache_oversized_response_is_not_retained():
    """Reject an oversized payload without evicting useful existing results."""
    with small_output_cache(budget=32):
        assert rpc._cache_output("kept", json.dumps({"value": 7}))
        assert not rpc._cache_output("large", json.dumps("x" * 100))
        assert rpc.get_cached_output("large") is None
        assert rpc.get_cached_output("kept") == {"value": 7}


@test()
def test_output_cache_tool_reply_preserves_complete_large_results():
    """Provide a valid download or return the complete response when it cannot fit."""
    original = rpc.MCP_SERVER.registry.methods["tools/call"]
    value = {"code": "x" * 60000}
    response = {"structuredContent": value, "content": [{"type": "text", "text": json.dumps(value)}]}
    try:
        for budget in (64, 100000):
            with small_output_cache(budget=budget):
                rpc.MCP_SERVER.registry.methods["tools/call"] = lambda *args, **kwargs: response
                rpc._install_tools_call_patch()
                result = rpc.MCP_SERVER.registry.methods["tools/call"]("large_result", {})
                if budget == 64:
                    assert result is response
                    assert not rpc._output_cache
                else:
                    preview = result["structuredContent"]
                    assert preview["_output_truncated"]
                    assert rpc.get_cached_output(preview["_output_id"]) == value
                    assert result["content"] == response["content"]
    finally:
        rpc.MCP_SERVER.registry.methods["tools/call"] = original
