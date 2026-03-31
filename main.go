package main

import (
	"ELF/myelf"
	"debug/elf"
	"github.com/sirupsen/logrus"
)

func main() {
	f, err := myelf.Open("hello_world")
	if err != nil {
		logrus.Errorf("%v", err)
	}
	err = f.AppendSections([]myelf.CustomSection{
		{
			Name: "Test Section",
			Data: []byte("Test Info"),
		},
	}, "new")
	if err != nil {
		logrus.Errorf("%v", err)
	}

	newFile, err := elf.Open("new")
	if err != nil {
		logrus.Errorf("%v", err)
	}
	logrus.Infof("%v", newFile)
	data, err := newFile.Sections[14].Data()
	logrus.Infof("%v %v", string(data), err)
}
