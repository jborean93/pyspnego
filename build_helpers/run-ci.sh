#!/bin/bash -ex

# Set by GHA setup-python
if [[ -n "${pythonLocation}" ]]; then
    PATH="${pythonLocation}/bin:${PATH}"
elif [[ "${GITHUB_ACTIONS}" == "true" ]]; then
    echo "pythonLocation is not set, refusing to fall back to the system Python" >&2
    exit 1
fi

source ./build_helpers/lib.sh
lib::setup::system_requirements
lib::setup::python_requirements
lib::sanity::run
lib::tests::run
