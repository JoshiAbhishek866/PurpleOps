"""
Fix proof: shows whether a security fix really worked.

It answers three questions about one finding:
  1. Did the attack work before the fix, and does it fail now?
  2. Is the same hole still open on related endpoints?
  3. Do normal users still get through?

No LLM is used and nothing is sent anywhere except the target you name.
"""
