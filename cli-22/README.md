# Measure BuildBarrel package validation (CLI-22)

This branch runs one self-run package validation on a standard GitHub-hosted runner
(`ubuntu-latest`). A push to the branch starts it. The requirement under test defaults to
`torch>=2.5,<3`.

The job builds the validation image from `image/` and installs the registry CLI from `wheels/`,
built from the registry's source at the commit in the wheels' version labels. It builds a probe
package that requires the requirement and starts a stand-in registry on the runner's loopback
(`standin.py`). The stand-in serves the registry's validation protocol and streams the public
distributions from PyPI. The validator claims the attempt, downloads only the versions it selects,
resolves and installs them in a container without networking, imports the probe and torch, and
reports the result.

The job log and step summary give the selected versions, the files downloaded against the files
listed, the elapsed time, the sampled disk use and the heartbeat gaps. No GPU is used and nothing
is uploaded.
