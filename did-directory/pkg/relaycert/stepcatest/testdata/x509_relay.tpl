{
  "subject": {{ toJson .Subject }},
  "sans": [{"type": "uri", "value": {{ toJson .Token.sub }}}],
  "keyUsage": ["digitalSignature"],
  "extKeyUsage": ["clientAuth"]
}
