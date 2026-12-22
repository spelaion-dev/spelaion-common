#!/bin/sh
# The knock host (ROLE=knock): records one knock, its place in the sequence ($1) and when.
echo "$1 $(date +%s)" >> /tmp/knocks
