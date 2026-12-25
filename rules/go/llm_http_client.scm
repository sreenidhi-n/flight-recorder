; Detects outbound HTTP calls (via net/http) where the first argument is a
; string-literal URL. The leading "." anchor restricts @url to the first child
; of argument_list so multi-argument calls like http.Post("url", contentType, body)
; do not also capture the second/third string arguments.
;
; Classification (LLM vs. non-LLM) happens in internal/contract.ClassifyLLMCaps
; against the built-in provider list and tass.contract.yaml llm_egress /
; internal_llm_wrappers (D-11 / T-8). Non-LLM calls are dropped before storage;
; the http_client rule covers them as network_access caps.
;
; NewRequest/NewRequestWithContext first arg is the HTTP method string, not the URL,
; so they will have no LLM endpoint match and ClassifyLLMCaps drops them — same
; outcome as the old hostname-predicate behaviour.
(call_expression
  function: (selector_expression
    operand: (identifier) @pkg
    field: (field_identifier) @method)
  arguments: (argument_list
    .
    (interpreted_string_literal) @url)
  (#match? @pkg "^http$")
  (#match? @method "^(Get|Post|Put|Delete|Head|Do|PostForm|NewRequest|NewRequestWithContext)$"))
