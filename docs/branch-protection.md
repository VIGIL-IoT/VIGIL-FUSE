# Branch protection

The repository ruleset should target `refs/heads/validation/vulnerable-corpus`, block deletion and force pushes, require pull requests, and require the `FUSE corpus integrity` status check. It does not require an approval count, so the sole maintainer can merge a reviewed maintenance pull request. Keep existing repository-wide rules unchanged.

Verify active ruleset settings through GitHub. Do not test protection by deleting or force-pushing the branch. Repository administrators and configured bypass actors may still override repository rules.
