// SPDX-License-Identifier: Apache-2.0

package blob

import (
	"context"
	"errors"
	"io"

	"github.com/NeoSymbian/store/server/internal/catalog"
	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
)

type Config struct {
	Endpoint  string
	AccessKey string
	SecretKey string
	Bucket    string
	Secure    bool
}

type Store struct {
	client *minio.Client
	bucket string
}

func New(config Config) (*Store, error) {
	if config.Endpoint == "" || config.AccessKey == "" || config.SecretKey == "" || config.Bucket == "" {
		return nil, errors.New("MinIO endpoint, access key, secret key and bucket are required")
	}
	client, err := minio.New(config.Endpoint, &minio.Options{
		Creds:  credentials.NewStaticV4(config.AccessKey, config.SecretKey, ""),
		Secure: config.Secure,
	})
	if err != nil {
		return nil, err
	}
	return &Store{client: client, bucket: config.Bucket}, nil
}

func (s *Store) EnsureBucket(ctx context.Context) error {
	exists, err := s.client.BucketExists(ctx, s.bucket)
	if exists || err != nil {
		return err
	}
	err = s.client.MakeBucket(ctx, s.bucket, minio.MakeBucketOptions{})
	if minio.ToErrorResponse(err).Code == "BucketAlreadyOwnedByYou" {
		return nil
	}
	return err
}

func (s *Store) Put(ctx context.Context, media catalog.Media, reader io.Reader) error {
	_, err := s.client.PutObject(ctx, s.bucket, media.SHA256, reader, media.Size, minio.PutObjectOptions{
		ContentType: media.MIME,
	})
	return err
}

func (s *Store) Get(ctx context.Context, sha string) (io.ReadCloser, error) {
	return s.client.GetObject(ctx, s.bucket, sha, minio.GetObjectOptions{})
}

// OpenPackage checks that the private object exists before handing its seekable
// reader to the HTTP server. A seek lets MinIO resume the stream at that offset.
func (s *Store) OpenPackage(ctx context.Context, sha string) (io.ReadSeekCloser, int64, error) {
	object, err := s.client.GetObject(ctx, s.bucket, sha, minio.GetObjectOptions{})
	if err != nil {
		return nil, 0, err
	}
	info, err := object.Stat()
	if err != nil {
		object.Close()
		return nil, 0, err
	}
	return object, info.Size, nil
}

// PutStaged stores a review attachment under its private staging key.
func (s *Store) PutStaged(ctx context.Context, objectKey string, media catalog.Media, reader io.Reader) error {
	_, err := s.client.PutObject(ctx, s.bucket, objectKey, reader, media.Size, minio.PutObjectOptions{
		ContentType: media.MIME,
	})
	return err
}

// PromoteStaged copies original bytes into the existing content-addressed
// namespace. Public reads still require a committed catalogue reference.
func (s *Store) PromoteStaged(ctx context.Context, objectKey string, media catalog.Media) error {
	_, err := s.client.CopyObject(ctx,
		minio.CopyDestOptions{Bucket: s.bucket, Object: media.SHA256},
		minio.CopySrcOptions{Bucket: s.bucket, Object: objectKey},
	)
	return err
}

// RemoveStaged reclaims a private review attachment after checking references.
func (s *Store) RemoveStaged(ctx context.Context, objectKey string) error {
	return s.client.RemoveObject(ctx, s.bucket, objectKey, minio.RemoveObjectOptions{})
}
