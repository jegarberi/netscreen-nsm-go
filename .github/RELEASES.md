# Release Process (Local GitHub Actions Only)

This project uses only **local GitHub Actions** - no external dependencies.

## Automatic Release on Tag Push

When you push a tag matching `v*`, the workflow will:

1. Build binaries locally using native Go tooling
2. Upload artifacts to Actions storage
3. Provide download links for manual release creation

### Manual Steps After Tag Push

```bash
# Tag and push
git tag -a v0.0.6 -m "release: 0.0.6"
git push origin v0.0.6
```

GitHub Actions will build the binaries and upload them. Then you can manually create the GitHub release via web UI.

### Manual Steps After Tag Push

1. Go to repository → Actions tab
2. Wait for workflow to complete (~5 minutes)
3. Download artifacts from Actions
4. Create manual release via: https://github.com/YOUR_USERNAME/netscreen-nsm-go/releases/new

## Workflow Features

- ✅ Uses only **native GitHub Actions** (checkout, setup-go, upload-artifact)
- ✅ No external action dependencies
- ✅ Builds Linux x64 binaries by default
- ✅ Provides macOS ARM64 build support (optional)

## Release Workflow Steps

1. **Checkout code** - Fetches all tags and branches
2. **Setup Go** - Installs Go based on `go.mod` requirements
3. **Build binaries** - Compiles nsm, nsmd, fwtool for Linux
4. **Generate release notes** - Extracts commit messages
5. **Upload artifacts** - Stores in GitHub Actions storage

## Binary Download from Actions

After tag push:
- Go to repository → Actions tab
- Find the latest "Release" workflow run
- Under "Artifacts" section, download files
- Upload to GitHub Release manually via web UI

### Artifact Files Available

| File | Size | Purpose |
|------|------|---------|
| `nsm` | ~13M | Main binary |
| `nsmd` | ~3.3M | NSM-only listener |
| `fwtool` | ~4.4M | CLI tool |

## Creating Release Manually

After Actions workflow completes:

1. **Download artifacts** from Actions tab
2. Go to **Releases → Create a new release**
3. Fill in:
   - Tag name: `v0.0.x`
   - Title: `Release vX.Y.Z`
   - Description: Paste release notes
4. Upload binaries as assets
5. Click "Publish release"

## Pre-Release Checklist

Before pushing a release tag:

- [ ] All tests pass: `go test -race ./...`
- [ ] Code review completed
- [ ] CHANGELOG.md updated (optional)
- [ ] No sensitive data in commit
- [ ] Build passes: `bash build.sh`

## Version Tagging Convention

- Use semantic versioning: `v1.0.0`, `v0.1.0`, `v0.0.x`
- Always prefix with `v`: tag is `v0.0.5`, not `0.0.5`
- Use descriptive commit messages for release notes

## Troubleshooting

### Artifacts Not Showing

If artifacts don't appear after workflow runs:

1. Wait 2-3 minutes for upload to complete
2. Refresh the Actions tab
3. Check for errors in workflow logs

### Workflow Fails

Check Actions logs for specific error messages:
- Go compilation errors → Review code changes
- Missing dependencies → Check `go.mod` and `go.sum`

## Security Notes

- Releases are created automatically via tag push
- No secrets required (uses native GitHub token)
- All builds done in GitHub Actions sandbox environment
- Binaries are uploaded securely to artifact storage

---

**Last Updated:** December 8, 2026  
**Workflow Status:** ✅ Active and Testing
