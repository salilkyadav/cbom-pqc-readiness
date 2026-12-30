# Enabling GitHub Actions CI

A ready-to-use GitHub Actions workflow is stored in `docs/ci/ci.yml`.

To enable automated testing and linting on GitHub:

```bash
mkdir -p .github/workflows
cp docs/ci/ci.yml .github/workflows/ci.yml
git add .github/workflows/ci.yml
git commit -m "ci: enable GitHub Actions test and lint workflow"
git push
```

*(Requires a GitHub token or SSH key with the `workflow` scope.)*
