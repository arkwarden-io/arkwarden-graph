// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

package ingest

import (
	"strings"
	"testing"

	"github.com/arkwarden-io/arkwarden-import/pkg/tfstate"
)

func queue(address, module, id string, tags map[string]string) tfstate.Instance {
	return tfstate.Instance{
		Mode: "managed", Type: "aws_sqs_queue", Name: "q", Address: address, Module: module,
		Provider: `provider["registry.terraform.io/hashicorp/aws"]`,
		ID:       id, ARN: "arn:aws:sqs:eu-west-2:111111111111:" + id, Tags: tags,
	}
}

// --drop-addresses drops a tag that names another node by its address or
// module path, not only the node's own.
func TestDropAddressesDropsTagsNamingOtherNodes(t *testing.T) {
	const other = `aws_sqs_queue.payroll["bigclient"]`
	reads := []Read{{Location: "app.tfstate", Docs: []tfstate.Document{{Source: "app.tfstate", Instances: []tfstate.Instance{
		queue(other, "", "one", nil),
		queue(`module.merger.aws_sqs_queue.q`, "module.merger", "two", nil),
		queue(`aws_sqs_queue.db`, "", "three", map[string]string{
			"feeds": other, "keyless": "see AWS_SQS_QUEUE.payroll", "path": "x module.merger", "team": "core",
		}),
	}}}}}
	for name, key := range map[string][]byte{"plain": nil, "hashed": testKey} {
		t.Run(name, func(t *testing.T) {
			o := hashedOpts(key)
			o.DropAddresses = true
			res, err := BuildAll(reads, nil, o)
			if err != nil {
				t.Fatal(err)
			}
			kept := 0
			for _, n := range res.Tables.Nodes {
				for k, v := range n.Tags {
					kept++
					if k != "team" {
						t.Errorf("kept %s = %s", k, v)
					}
				}
			}
			if kept != 1 {
				t.Errorf("%d tags kept", kept)
			}
		})
	}
}

// A for_each key that is a token or a tokened URL is not written, in a
// resource's address or a module's, and the instances stay apart.
func TestCredentialInstanceKeysAreNotWritten(t *testing.T) {
	url := "https://hooks.example.test/x?token=dummy-value"
	token := "ghp_" + strings.Repeat("a1B2", 9)
	module := `module.m["` + token + `"]`
	reads := []Read{{Location: "app.tfstate", Docs: []tfstate.Document{{Source: "app.tfstate", Instances: []tfstate.Instance{
		queue(`aws_sqs_queue.q["`+url+`"]`, "", "", nil),
		queue(`aws_sqs_queue.q["`+url+`2"]`, "", "", nil),
		queue(module+`.aws_sqs_queue.q`, module, "three", nil),
	}}}}}
	for i := range reads[0].Docs[0].Instances[:2] {
		reads[0].Docs[0].Instances[i].ARN = ""
	}
	res, err := BuildAll(reads, nil, hashedOpts(nil))
	if err != nil {
		t.Fatal(err)
	}
	for file, data := range writeHashed(t, res) {
		for _, secret := range []string{token, "dummy-value"} {
			if strings.Contains(string(data), secret) {
				t.Errorf("%s holds %q", file, secret)
			}
		}
	}
	resources, calls := 0, 0
	for _, n := range res.Tables.Nodes {
		for _, v := range []string{n.Address, n.Module, n.Name, n.NativeID} {
			if strings.Contains(v, token) || strings.Contains(v, "dummy-value") {
				t.Errorf("node holds %q", v)
			}
		}
		switch n.Kind {
		case "resource":
			resources++
		case "module_call":
			calls++
		}
	}
	if resources != 3 || calls != 1 {
		t.Errorf("%d resources, %d module calls", resources, calls)
	}
	if reads[0].Docs[0].Instances[2].Module != module {
		t.Error("the document given was changed")
	}
}

// A tag that holds a withheld instance key is not written, on any node, with
// or without --drop-addresses.
func TestTagsHoldingAWithheldKeyAreDropped(t *testing.T) {
	url := "https://hooks.example.test/x?sig=dummy-value"
	address := `aws_sqs_queue.q["` + url + `"]`
	reads := []Read{{Location: "app.tfstate", Docs: []tfstate.Document{{Source: "app.tfstate", Instances: []tfstate.Instance{
		queue(`aws_sqs_queue.db`, "", "one", map[string]string{"feeds": "see " + strings.ToUpper(url), url: "x"}),
		queue(address, "", "two", map[string]string{"endpoint": url, "note": "for " + url, "team": "core"}),
	}}}}}
	for _, drop := range []bool{false, true} {
		o := hashedOpts(nil)
		o.DropAddresses = drop
		res, err := BuildAll(reads, nil, o)
		if err != nil {
			t.Fatal(err)
		}
		for file, data := range writeHashed(t, res) {
			if strings.Contains(strings.ToLower(string(data)), "dummy-value") {
				t.Errorf("drop=%v: %s holds the key", drop, file)
			}
		}
		kept := 0
		for _, n := range res.Tables.Nodes {
			kept += len(n.Tags)
		}
		if kept != 1 {
			t.Errorf("drop=%v: %d tags kept", drop, kept)
		}
	}
}
