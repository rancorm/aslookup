#!/bin/sh
#
CURL=$(which curl)

$CURL -s ifconfig.co | tr '\n' ' ' 
