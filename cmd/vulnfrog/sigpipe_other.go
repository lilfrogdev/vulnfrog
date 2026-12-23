//go:build !unix

package main

func ignoreSIGPIPE() func() { return func() {} }
