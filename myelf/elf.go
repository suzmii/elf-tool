package myelf

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"unsafe"
)

type File struct {
	file    *os.File
	stat    os.FileInfo
	sr      *io.SectionReader
	elfFile *elf.File

	header elf.Header64
}

type CustomSection struct {
	Name string
	Data []byte
}

func (f *File) init() error {
	// 加载header, section head, program head
	if f.file == nil {
		return errors.New("no file to read, file is nil")
	}
	var err error
	f.sr = io.NewSectionReader(f.file, 0, 1<<63-1) //文件大小最大为 1<<63 -1 字节

	if f.elfFile, err = elf.NewFile(f.file); err != nil {
		return err
	}

	if f.elfFile.Class != elf.ELFCLASS64 {
		return errors.New("not 64-bit elf file")
	}

	if err = binary.Read(f.file, f.elfFile.ByteOrder, &f.header); err != nil {
		return err
	}

	if f.stat, err = f.file.Stat(); err != nil {
		return err
	}

	return nil
}

func (f *File) AppendSections(customSections []CustomSection, outputFilename string) error {
	/*
		1. check 判断shStr位置，如果任何一个segment或section在shStr section前，则拷贝整个文件，否则拷贝到shStr section前
		2. load 加载section heads和shStr
		3. process custom section 创建CustomSections的数据，同时将节名加入到shStr中，在section heads中创建对应的head
		4. update 更新shStr的head，更新section heads，更新ELFHead
		5. build 整理数据，按顺序写入ELF, [拷贝数据(见1)], custom customSections' Data, shStr, sh
	*/
	var err error
	// 1. check
	shStrOK := true
	shStrOff := f.elfFile.Sections[f.header.Shstrndx].Offset
	for _, v := range f.elfFile.Sections {
		if shStrOff < v.Offset && v.Type != elf.SHT_NOBITS { // NO BITS类型不占用文件空间，offset应当被忽略
			shStrOK = false
		}
	}

	for _, v := range f.elfFile.Progs {
		if shStrOff < v.Off+v.Filesz {
			shStrOK = false
		}
	}
	copyRange := f.elfFile.Sections[f.header.Shstrndx].Offset - 1
	if !shStrOK {
		copyRange = uint64(f.stat.Size())
	}

	// 2. load
	// section head
	sh := make([]elf.Section64, f.header.Shnum)
	shData := make([]byte, uint64(f.header.Shnum)*uint64(f.header.Shentsize))
	_, err = f.sr.ReadAt(shData, int64(f.header.Shoff))
	if err != nil {
		return err
	}
	for i := uint16(0); i < f.header.Shnum; i++ {
		off := uintptr(i) * uintptr(f.header.Shentsize)
		if err = binary.Read(bytes.NewReader(shData[off:]), f.elfFile.ByteOrder, &sh[i]); err != nil {
			return err
		}
	}

	// shStr
	shStr, err := f.elfFile.Sections[f.header.Shstrndx].Data()
	if err != nil {
		return fmt.Errorf("failed to read section names: %v", err)
	}
	// 3. process custom customSections
	var customData []byte
	for _, v := range customSections {
		start := len(customData) + 1
		count := len(v.Data)
		customData = append(customData, v.Data...)

		strStart := len(shStr)
		shStr = append(shStr, append([]byte(v.Name), 0)...)

		sh = append(sh, elf.Section64{
			Name: uint32(strStart),
			Type: uint32(elf.SHT_NOTE),
			Off:  uint64(start) + copyRange,
			Size: uint64(count),
		})
	}

	// 4. update
	/*
		[HEAD][copy][new section Data][sh str][sh]
	*/
	newHead := f.header
	newHead.Shoff = copyRange + uint64(len(customData)) + uint64(len(shStr)) + 1
	newHead.Shnum++
	sh[f.header.Shstrndx].Off = copyRange + uint64(len(customData)) + 1
	sh[f.header.Shstrndx].Size = uint64(len(shStr))
	// 5. build

	/*
		共有[HEAD][copy][new section Data][sh str][sh] 5段
	*/
	out, err := os.Create(outputFilename)
	if err != nil {
		return err
	}
	defer out.Close()
	// HEAD
	{
		buf := bytes.NewBuffer(make([]byte, 0, unsafe.Sizeof(newHead)))
		if err = binary.Write(buf, f.elfFile.ByteOrder, newHead); err != nil {
			return err
		}
		if _, err = out.Write(buf.Bytes()); err != nil {
			return err
		}
	}
	// copy
	_, err = io.Copy(out, io.NewSectionReader(f.file, int64(f.header.Ehsize), int64(copyRange-uint64(f.header.Ehsize))+1))
	if err != nil {
		return err
	}
	// custom data
	if _, err = out.Write(customData); err != nil {
		return err
	}
	// ShStr
	if _, err = out.Write(shStr); err != nil {
		return err
	}
	// sh
	{
		buf := bytes.NewBuffer(make([]byte, 0, unsafe.Sizeof(elf.Section64{})*uintptr(len(sh))))
		for i := 0; i < len(sh); i++ {
			err = binary.Write(buf, f.elfFile.ByteOrder, sh[i])
			if err != nil {
				return err
			}
		}
		if _, err = out.Write(buf.Bytes()); err != nil {
			return err
		}
	}

	return nil
}

func (f *File) Close() error {
	return f.file.Close()
}

func Open(filename string) (*File, error) {
	f, err := os.Open(filename)
	if err != nil {
		return nil, err
	}

	res := &File{file: f}

	if err = res.init(); err != nil {
		return nil, fmt.Errorf("failed to init: %v", err)
	}

	return res, nil
}
