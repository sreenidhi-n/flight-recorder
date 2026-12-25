; Detects outbound HTTP client calls via net/http.
;
; Pattern 1 — convenience functions: http.Get, http.Post, http.PostForm, http.Head
;   These are the one-shot helpers where the package name is the call receiver.
;
; Pattern 2 — request construction: http.NewRequest, http.NewRequestWithContext
;   Production Go code almost never calls http.Get/Post directly. Instead it
;   builds a *http.Request and calls client.Do(req). Tree-sitter cannot track
;   that `client` is a *http.Client (no type inference), so we detect the
;   request-construction call instead — it is the mandatory prerequisite of
;   every client.Do() invocation and carries the method + URL.
;
; The @method capture provides the matched symbol for capability ID construction.
(call_expression
  function: (selector_expression
    operand: (identifier) @pkg
    field: (field_identifier) @method)
  (#match? @pkg "^http$")
  (#match? @method "^(Get|Post|Put|Delete|Head|PostForm|NewRequest|NewRequestWithContext)$"))
