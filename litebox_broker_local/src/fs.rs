// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use alloc::string::String;
use alloc::vec::Vec;

use litebox_broker_protocol::error::ErrorCode;
use litebox_broker_protocol::fs::{
    ChmodFileRequest, ChmodHandleRequest, ChownFileRequest, DirectoryPayloadError,
    DirectoryReadMode, DirectoryTransferError, FileAccessMode, FileDirectoryEntry, FileError,
    FileLockOperation, FileMode, FileOpenFlags, FilePathResponse, FileSeekWhence, FileStatus,
    FileUser, HandleFilePathRequest, HandleFileStatusRequest, IsTerminalFileRequest,
    LockFileRequest, MAX_FILE_TRANSFER_SIZE, MapFileRequest, MapFileResponse, MkdirFileRequest,
    MountFileRequest, MoveMountFileRequest, OpenFileRequest, PathAnchor, PathFileStatusRequest,
    ReadDirectoryRequest, ReadDirectoryResponse, ReadFileRequest, ReadLinkFileRequest,
    RenameFileRequest, RmdirFileRequest, SeekFileRequest, SetFileTimes, SetTimesFileRequest,
    SymlinkFileRequest, TerminalControlFileRequest, TruncateFileRequest, UnlinkFileRequest,
    WriteFileRequest, try_decode_directory_entries,
};
use litebox_broker_protocol::message::{BrokerOperation, BrokerResult, FileRequest, FileResponse};
use litebox_broker_protocol::shared_buffer::{SHARED_BUFFER_SLOT_SIZE, SharedBufferSequence};
use litebox_broker_protocol::terminal::{TerminalOperation, TerminalResponse};
use litebox_broker_protocol::{ObjectHandle, ProcessId};
use litebox_broker_transport::channel::LocalCallChannel;
use litebox_platform::buffer::{ReadBuffer, WriteBuffer};

use crate::{BrokerLocal, BrokerLocalError, Result};

type FileOperationResult<T> = core::result::Result<T, FileError>;
type DirectoryReadResult = FileOperationResult<(ReadDirectoryResponse, Vec<FileDirectoryEntry>)>;

impl<Channel: LocalCallChannel> BrokerLocal<Channel> {
    /// Opens an optionally anchored fs path.
    ///
    /// # Panics
    ///
    /// Panics if the buffer sequence is inconsistent or the broker returns
    /// a response for another file operation.
    #[expect(
        clippy::too_many_arguments,
        reason = "one parameter per open request field, plus the path's shared buffer"
    )]
    pub fn open_file(
        &self,
        path_buffer: SharedBufferSequence,
        dir: PathAnchor,
        path: &str,
        user: FileUser,
        access: FileAccessMode,
        flags: FileOpenFlags,
        mode: FileMode,
    ) -> Result<FileOperationResult<ObjectHandle>, Channel::Error> {
        self.write_file_buffer(path_buffer, path.as_bytes(), SHARED_BUFFER_SLOT_SIZE)?;
        match self.request_file(FileRequest::Open(OpenFileRequest {
            dir,
            path: path_buffer,
            user,
            access,
            flags,
            mode,
        }))? {
            FileResponse::Open(response) => Ok(Ok(response.handle)),
            FileResponse::Failed(error) => Ok(Err(error)),
            response => panic!("broker returned unexpected file open response: {response:?}"),
        }
    }

    /// Reads from an open file.
    ///
    /// # Panics
    ///
    /// Panics if the buffer sequence is inconsistent or the broker returns
    /// an invalid response.
    pub fn read_file(
        &self,
        handle: ObjectHandle,
        buffer: SharedBufferSequence,
        destination: &mut dyn ReadBuffer,
        offset: Option<u64>,
        access_len: u64,
    ) -> Result<FileOperationResult<usize>, Channel::Error> {
        self.validate_file_buffer(buffer, destination.len(), MAX_FILE_TRANSFER_SIZE)?;
        match self.request_file(FileRequest::Read(ReadFileRequest {
            handle,
            buffer,
            offset,
            access_len,
        }))? {
            FileResponse::Read(response) => {
                assert!(
                    response.read <= buffer.length(),
                    "broker returned oversized file read"
                );
                let read = response.read as usize;
                self.copy_from_shared_buffer(buffer, read, destination)?;
                Ok(Ok(read))
            }
            FileResponse::Failed(error) => Ok(Err(error)),
            response => panic!("broker returned unexpected file read response: {response:?}"),
        }
    }

    /// Writes to an open file.
    ///
    /// # Panics
    ///
    /// Panics if the buffer sequence is inconsistent or the broker returns
    /// an invalid response.
    pub fn write_file(
        &self,
        handle: ObjectHandle,
        buffer: SharedBufferSequence,
        data: &dyn WriteBuffer,
        offset: Option<u64>,
        access_len: u64,
    ) -> Result<FileOperationResult<usize>, Channel::Error> {
        self.validate_file_buffer(buffer, data.len(), MAX_FILE_TRANSFER_SIZE)?;
        self.copy_to_shared_buffer(buffer, 0, data)?;
        match self.request_file(FileRequest::Write(WriteFileRequest {
            handle,
            buffer,
            offset,
            access_len,
        }))? {
            FileResponse::Write(response) => {
                assert!(
                    response.written <= buffer.length(),
                    "broker returned oversized file write"
                );
                Ok(Ok(response.written as usize))
            }
            FileResponse::Failed(error) => Ok(Err(error)),
            response => panic!("broker returned unexpected file write response: {response:?}"),
        }
    }

    /// Repositions an open file.
    ///
    /// # Panics
    ///
    /// Panics if the broker returns a response for another file operation.
    pub fn seek_file(
        &self,
        handle: ObjectHandle,
        offset: i64,
        whence: FileSeekWhence,
    ) -> Result<FileOperationResult<u64>, Channel::Error> {
        match self.request_file(FileRequest::Seek(SeekFileRequest {
            handle,
            offset,
            whence,
        }))? {
            FileResponse::Seek(response) => Ok(Ok(response.offset)),
            FileResponse::Failed(error) => Ok(Err(error)),
            response => panic!("broker returned unexpected file seek response: {response:?}"),
        }
    }

    /// Truncates an open file.
    ///
    /// # Panics
    ///
    /// Panics if the broker returns a response for another file operation.
    pub fn truncate_file(
        &self,
        handle: ObjectHandle,
        length: u64,
        reset_offset: bool,
    ) -> Result<FileOperationResult<()>, Channel::Error> {
        match self.request_file(FileRequest::Truncate(TruncateFileRequest {
            handle,
            length,
            reset_offset,
        }))? {
            FileResponse::Truncate => Ok(Ok(())),
            FileResponse::Failed(error) => Ok(Err(error)),
            response => panic!("broker returned unexpected file truncate response: {response:?}"),
        }
    }

    /// Attempts an advisory lock operation on an open file without waiting.
    ///
    /// # Panics
    ///
    /// Panics if the broker returns a response for another file operation.
    pub fn lock_file(
        &self,
        handle: ObjectHandle,
        operation: FileLockOperation,
    ) -> Result<FileOperationResult<()>, Channel::Error> {
        match self.request_file(FileRequest::Lock(LockFileRequest { handle, operation }))? {
            FileResponse::Lock => Ok(Ok(())),
            FileResponse::Failed(error) => Ok(Err(error)),
            response => panic!("broker returned unexpected file lock response: {response:?}"),
        }
    }

    /// Requests the host shared object holding an open file's contents, covering its bytes up to
    /// `end`, which the broker delivers out of band under the returned token.
    ///
    /// # Panics
    ///
    /// Panics if the broker returns a response for another file operation.
    pub fn map_file(
        &self,
        handle: ObjectHandle,
        end: u64,
    ) -> Result<FileOperationResult<MapFileResponse>, Channel::Error> {
        match self.request_file(FileRequest::Map(MapFileRequest { handle, end }))? {
            FileResponse::Map(response) => Ok(Ok(response)),
            FileResponse::Failed(error) => Ok(Err(error)),
            response => panic!("broker returned unexpected file map response: {response:?}"),
        }
    }

    /// Reads one encoded page of directory entries.
    ///
    /// # Panics
    ///
    /// Panics if the buffer sequence is inconsistent or the broker returns
    /// an invalid response or directory payload.
    pub fn read_directory(
        &self,
        handle: ObjectHandle,
        buffer: SharedBufferSequence,
        mode: DirectoryReadMode,
    ) -> Result<DirectoryReadResult, Channel::Error> {
        self.validate_file_buffer(buffer, buffer.length() as usize, MAX_FILE_TRANSFER_SIZE)?;
        match self.request_file(FileRequest::ReadDirectory(ReadDirectoryRequest {
            handle,
            buffer,
            mode,
        }))? {
            FileResponse::ReadDirectory(response) => {
                assert!(
                    response.length <= buffer.length(),
                    "broker returned oversized file directory payload"
                );
                let mut payload = Vec::new();
                payload
                    .try_reserve_exact(response.length as usize)
                    .map_err(|_| BrokerLocalError::Broker(ErrorCode::OutOfMemory))?;
                payload.resize(response.length as usize, 0);
                self.read_shared_buffer(buffer, &mut payload);
                let entries = match try_decode_directory_entries(&payload) {
                    Ok(entries) => entries,
                    Err(DirectoryTransferError::OutOfMemory) => {
                        return Err(BrokerLocalError::Broker(ErrorCode::OutOfMemory));
                    }
                    Err(DirectoryTransferError::Payload(
                        DirectoryPayloadError::Malformed | DirectoryPayloadError::TooLarge,
                    )) => panic!("broker returned malformed file directory payload"),
                    Err(error) => {
                        panic!("broker returned unsupported file directory payload error: {error}")
                    }
                };
                match mode {
                    DirectoryReadMode::List(start) => {
                        assert_eq!(response.first_index, start);
                        if let Some(next_index) = response.next_index {
                            assert!(
                                !entries.is_empty()
                                    && start.checked_add(entries.len() as u64) == Some(next_index),
                                "broker returned inconsistent file directory continuation"
                            );
                        }
                    }
                    DirectoryReadMode::Cursor(_) => assert!(response.next_index.is_none()),
                }
                Ok(Ok((response, entries)))
            }
            FileResponse::Failed(error) => Ok(Err(error)),
            response => {
                panic!("broker returned unexpected file directory response: {response:?}")
            }
        }
    }

    /// Returns status for an optionally anchored path.
    ///
    /// # Panics
    ///
    /// Panics if the buffer sequence is inconsistent or the broker returns
    /// a response for another file operation.
    pub fn path_file_status(
        &self,
        path_buffer: SharedBufferSequence,
        dir: PathAnchor,
        path: &str,
        user: FileUser,
        follow_symlinks: bool,
    ) -> Result<FileOperationResult<FileStatus>, Channel::Error> {
        self.write_file_buffer(path_buffer, path.as_bytes(), SHARED_BUFFER_SLOT_SIZE)?;
        match self.request_file(FileRequest::PathStatus(PathFileStatusRequest {
            dir,
            path: path_buffer,
            user,
            follow_symlinks,
        }))? {
            FileResponse::PathStatus(status) => Ok(Ok(status)),
            FileResponse::Failed(error) => Ok(Err(error)),
            response => {
                panic!("broker returned unexpected file path-status response: {response:?}")
            }
        }
    }

    /// Returns status for an open file.
    ///
    /// # Panics
    ///
    /// Panics if the broker returns a response for another file operation.
    pub fn handle_file_status(
        &self,
        handle: ObjectHandle,
    ) -> Result<FileOperationResult<FileStatus>, Channel::Error> {
        match self.request_file(FileRequest::HandleStatus(HandleFileStatusRequest {
            handle,
        }))? {
            FileResponse::HandleStatus(status) => Ok(Ok(status)),
            FileResponse::Failed(error) => Ok(Err(error)),
            response => {
                panic!("broker returned unexpected file handle-status response: {response:?}")
            }
        }
    }

    /// Changes timestamps for an open file.
    ///
    /// # Panics
    ///
    /// Panics if the broker returns a response for another file operation.
    pub fn set_file_times(
        &self,
        handle: ObjectHandle,
        user: FileUser,
        times: &SetFileTimes,
    ) -> Result<FileOperationResult<()>, Channel::Error> {
        match self.request_file(FileRequest::SetTimes(SetTimesFileRequest {
            handle,
            user,
            times: *times,
        }))? {
            FileResponse::SetTimes => Ok(Ok(())),
            FileResponse::Failed(error) => Ok(Err(error)),
            response => panic!("broker returned unexpected file set-times response: {response:?}"),
        }
    }

    /// Determines whether an open file is connected to a terminal.
    ///
    /// # Panics
    ///
    /// Panics if the broker returns a response for another file operation.
    pub fn is_terminal_file(
        &self,
        handle: ObjectHandle,
    ) -> Result<FileOperationResult<bool>, Channel::Error> {
        match self.request_file(FileRequest::IsTerminal(IsTerminalFileRequest { handle }))? {
            FileResponse::IsTerminal(is_terminal) => Ok(Ok(is_terminal)),
            FileResponse::Failed(error) => Ok(Err(error)),
            response => {
                panic!("broker returned unexpected file terminal-query response: {response:?}")
            }
        }
    }

    /// Controls the shared terminal backing an open file.
    ///
    /// # Panics
    ///
    /// Panics if the broker returns a response for another file operation.
    pub fn terminal_control(
        &self,
        handle: ObjectHandle,
        operation: TerminalOperation,
    ) -> Result<FileOperationResult<TerminalResponse>, Channel::Error> {
        match self.request_file(FileRequest::TerminalControl(TerminalControlFileRequest {
            handle,
            operation,
        }))? {
            FileResponse::TerminalControl(response) => Ok(Ok(response)),
            FileResponse::Failed(error) => Ok(Err(error)),
            response => {
                panic!("broker returned unexpected file terminal-control response: {response:?}")
            }
        }
    }

    /// Changes mode bits for an optionally anchored path.
    ///
    /// # Panics
    ///
    /// Panics if the buffer sequence is inconsistent or the broker returns
    /// a response for another file operation.
    pub fn chmod_file(
        &self,
        path_buffer: SharedBufferSequence,
        dir: PathAnchor,
        path: &str,
        user: FileUser,
        mode: FileMode,
    ) -> Result<FileOperationResult<()>, Channel::Error> {
        self.write_file_buffer(path_buffer, path.as_bytes(), SHARED_BUFFER_SLOT_SIZE)?;
        match self.request_file(FileRequest::Chmod(ChmodFileRequest {
            dir,
            path: path_buffer,
            user,
            mode,
        }))? {
            FileResponse::Chmod => Ok(Ok(())),
            FileResponse::Failed(error) => Ok(Err(error)),
            response => panic!("broker returned unexpected file chmod response: {response:?}"),
        }
    }

    /// Changes mode bits on an open object.
    ///
    /// # Panics
    ///
    /// Panics if the broker returns a response for another operation.
    pub fn chmod_handle(
        &self,
        handle: ObjectHandle,
        user: FileUser,
        mode: FileMode,
    ) -> Result<FileOperationResult<()>, Channel::Error> {
        match self.request_file(FileRequest::ChmodHandle(ChmodHandleRequest {
            handle,
            user,
            mode,
        }))? {
            FileResponse::ChmodHandle => Ok(Ok(())),
            FileResponse::Failed(error) => Ok(Err(error)),
            response => panic!("broker returned unexpected handle chmod response: {response:?}"),
        }
    }

    /// Changes ownership for an optionally anchored path.
    ///
    /// # Panics
    ///
    /// Panics if the buffer sequence is inconsistent or the broker returns
    /// a response for another file operation.
    pub fn chown_file(
        &self,
        path_buffer: SharedBufferSequence,
        dir: PathAnchor,
        path: &str,
        acting_user: FileUser,
        user: Option<u16>,
        group: Option<u16>,
    ) -> Result<FileOperationResult<()>, Channel::Error> {
        self.write_file_buffer(path_buffer, path.as_bytes(), SHARED_BUFFER_SLOT_SIZE)?;
        match self.request_file(FileRequest::Chown(ChownFileRequest {
            dir,
            path: path_buffer,
            acting_user,
            user,
            group,
        }))? {
            FileResponse::Chown => Ok(Ok(())),
            FileResponse::Failed(error) => Ok(Err(error)),
            response => panic!("broker returned unexpected file chown response: {response:?}"),
        }
    }

    /// Removes a file at an optionally anchored path.
    ///
    /// # Panics
    ///
    /// Panics if the buffer sequence is inconsistent or the broker returns
    /// a response for another file operation.
    pub fn unlink_file(
        &self,
        path_buffer: SharedBufferSequence,
        dir: PathAnchor,
        path: &str,
        user: FileUser,
    ) -> Result<FileOperationResult<()>, Channel::Error> {
        self.write_file_buffer(path_buffer, path.as_bytes(), SHARED_BUFFER_SLOT_SIZE)?;
        match self.request_file(FileRequest::Unlink(UnlinkFileRequest {
            dir,
            path: path_buffer,
            user,
        }))? {
            FileResponse::Unlink => Ok(Ok(())),
            FileResponse::Failed(error) => Ok(Err(error)),
            response => panic!("broker returned unexpected file unlink response: {response:?}"),
        }
    }

    /// Renames a file or directory between optionally anchored paths.
    ///
    /// # Panics
    ///
    /// Panics if the buffer sequence is inconsistent or the broker returns
    /// a response for another file operation.
    pub fn rename_file(
        &self,
        paths_buffer: SharedBufferSequence,
        old_dir: PathAnchor,
        old_path: &str,
        new_dir: PathAnchor,
        new_path: &str,
        user: FileUser,
    ) -> Result<FileOperationResult<()>, Channel::Error> {
        let length = old_path
            .len()
            .checked_add(new_path.len())
            .ok_or(BrokerLocalError::Broker(ErrorCode::ResourceExhausted))?;
        self.validate_file_buffer(paths_buffer, length, SHARED_BUFFER_SLOT_SIZE)?;
        let old_path_length = u32::try_from(old_path.len())
            .map_err(|_| BrokerLocalError::Broker(ErrorCode::ResourceExhausted))?;
        self.write_shared_buffer_at(paths_buffer, 0, old_path.as_bytes());
        self.write_shared_buffer_at(paths_buffer, old_path.len(), new_path.as_bytes());
        match self.request_file(FileRequest::Rename(RenameFileRequest {
            old_dir,
            new_dir,
            paths: paths_buffer,
            old_path_length,
            user,
        }))? {
            FileResponse::Rename => Ok(Ok(())),
            FileResponse::Failed(error) => Ok(Err(error)),
            response => panic!("broker returned unexpected file rename response: {response:?}"),
        }
    }

    /// Creates a directory at an optionally anchored path.
    ///
    /// # Panics
    ///
    /// Panics if the buffer sequence is inconsistent or the broker returns
    /// a response for another file operation.
    pub fn mkdir_file(
        &self,
        path_buffer: SharedBufferSequence,
        dir: PathAnchor,
        path: &str,
        user: FileUser,
        mode: FileMode,
    ) -> Result<FileOperationResult<()>, Channel::Error> {
        self.write_file_buffer(path_buffer, path.as_bytes(), SHARED_BUFFER_SLOT_SIZE)?;
        match self.request_file(FileRequest::Mkdir(MkdirFileRequest {
            dir,
            path: path_buffer,
            user,
            mode,
        }))? {
            FileResponse::Mkdir => Ok(Ok(())),
            FileResponse::Failed(error) => Ok(Err(error)),
            response => panic!("broker returned unexpected file mkdir response: {response:?}"),
        }
    }

    /// Mounts a fresh tmpfs at an absolute directory path.
    ///
    /// # Panics
    ///
    /// Panics if the buffer sequence is inconsistent or the broker returns
    /// a response for another file operation.
    pub fn mount_in_mem(
        &self,
        path_buffer: SharedBufferSequence,
        path: &str,
        user: FileUser,
    ) -> Result<FileOperationResult<()>, Channel::Error> {
        self.write_file_buffer(path_buffer, path.as_bytes(), SHARED_BUFFER_SLOT_SIZE)?;
        match self.request_file(FileRequest::Mount(MountFileRequest {
            path: path_buffer,
            user,
        }))? {
            FileResponse::Mount => Ok(Ok(())),
            FileResponse::Failed(error) => Ok(Err(error)),
            response => panic!("broker returned unexpected file mount response: {response:?}"),
        }
    }

    /// Moves a mount; see [`MoveMountFileRequest`].
    ///
    /// # Panics
    ///
    /// Panics if the buffer sequence is inconsistent or the broker returns
    /// a response for another file operation.
    pub fn move_mount(
        &self,
        paths_buffer: SharedBufferSequence,
        source: &str,
        target: &str,
        user: FileUser,
    ) -> Result<FileOperationResult<()>, Channel::Error> {
        let length = source
            .len()
            .checked_add(target.len())
            .ok_or(BrokerLocalError::Broker(ErrorCode::ResourceExhausted))?;
        self.validate_file_buffer(paths_buffer, length, SHARED_BUFFER_SLOT_SIZE)?;
        let source_path_length = u32::try_from(source.len())
            .map_err(|_| BrokerLocalError::Broker(ErrorCode::ResourceExhausted))?;
        self.write_shared_buffer_at(paths_buffer, 0, source.as_bytes());
        self.write_shared_buffer_at(paths_buffer, source.len(), target.as_bytes());
        match self.request_file(FileRequest::MoveMount(MoveMountFileRequest {
            paths: paths_buffer,
            source_path_length,
            user,
        }))? {
            FileResponse::MoveMount => Ok(Ok(())),
            FileResponse::Failed(error) => Ok(Err(error)),
            response => panic!("broker returned unexpected mount move response: {response:?}"),
        }
    }

    /// Removes a directory at an optionally anchored path.
    ///
    /// # Panics
    ///
    /// Panics if the buffer sequence is inconsistent or the broker returns
    /// a response for another file operation.
    pub fn rmdir_file(
        &self,
        path_buffer: SharedBufferSequence,
        dir: PathAnchor,
        path: &str,
        user: FileUser,
    ) -> Result<FileOperationResult<()>, Channel::Error> {
        self.write_file_buffer(path_buffer, path.as_bytes(), SHARED_BUFFER_SLOT_SIZE)?;
        match self.request_file(FileRequest::Rmdir(RmdirFileRequest {
            dir,
            path: path_buffer,
            user,
        }))? {
            FileResponse::Rmdir => Ok(Ok(())),
            FileResponse::Failed(error) => Ok(Err(error)),
            response => panic!("broker returned unexpected file rmdir response: {response:?}"),
        }
    }

    /// Creates a symbolic link at an optionally anchored `linkpath`, storing `target` verbatim.
    ///
    /// `buffer` must exactly fit the linkpath followed by the target, within one slot.
    ///
    /// # Panics
    ///
    /// Panics if the buffer sequence is inconsistent or the broker returns
    /// a response for another file operation.
    pub fn symlink_file(
        &self,
        buffer: SharedBufferSequence,
        target: &str,
        dir: PathAnchor,
        linkpath: &str,
        user: FileUser,
    ) -> Result<FileOperationResult<()>, Channel::Error> {
        let length = linkpath
            .len()
            .checked_add(target.len())
            .filter(|length| *length <= SHARED_BUFFER_SLOT_SIZE as usize)
            .ok_or(BrokerLocalError::Broker(ErrorCode::ResourceExhausted))?;
        self.validate_file_buffer(buffer, length, SHARED_BUFFER_SLOT_SIZE)?;
        let path_length =
            u32::try_from(linkpath.len()).expect("linkpath fits one shared-buffer slot");
        self.write_shared_buffer_at(buffer, 0, linkpath.as_bytes());
        self.write_shared_buffer_at(buffer, linkpath.len(), target.as_bytes());
        match self.request_file(FileRequest::Symlink(SymlinkFileRequest {
            dir,
            buffer,
            path_length,
            user,
        }))? {
            FileResponse::Symlink => Ok(Ok(())),
            FileResponse::Failed(error) => Ok(Err(error)),
            response => panic!("broker returned unexpected file symlink response: {response:?}"),
        }
    }

    /// Reads the target of the symbolic link at an optionally anchored path.
    ///
    /// `buffer` carries the path to the broker and the target back, so it must fit both.
    ///
    /// # Panics
    ///
    /// Panics if the buffer sequence is inconsistent or the broker returns
    /// a response for another file operation or an invalid target.
    pub fn read_link_file(
        &self,
        buffer: SharedBufferSequence,
        dir: PathAnchor,
        path: &str,
        user: FileUser,
    ) -> Result<FileOperationResult<String>, Channel::Error> {
        let path_length = self.write_path_query_buffer(buffer, path)?;
        match self.request_file(FileRequest::ReadLink(ReadLinkFileRequest {
            dir,
            buffer,
            path_length,
            user,
        }))? {
            FileResponse::ReadLink(response) => {
                Ok(Ok(self.read_path_response_buffer(buffer, response)?))
            }
            FileResponse::Failed(error) => Ok(Err(error)),
            response => panic!("broker returned unexpected file read-link response: {response:?}"),
        }
    }

    /// Reads the name of an open file; see [`HandleFilePathRequest`].
    ///
    /// # Panics
    ///
    /// Panics if the buffer sequence is inconsistent or the broker returns
    /// a response for another file operation or an invalid path.
    pub fn handle_file_path(
        &self,
        handle: ObjectHandle,
        buffer: SharedBufferSequence,
    ) -> Result<FileOperationResult<String>, Channel::Error> {
        if buffer.length() > SHARED_BUFFER_SLOT_SIZE {
            return Err(BrokerLocalError::Broker(ErrorCode::ResourceExhausted));
        }
        match self.request_file(FileRequest::HandlePath(HandleFilePathRequest {
            handle,
            buffer,
        }))? {
            FileResponse::HandlePath(response) => {
                Ok(Ok(self.read_path_response_buffer(buffer, response)?))
            }
            FileResponse::Failed(error) => Ok(Err(error)),
            response => {
                panic!("broker returned unexpected file handle-path response: {response:?}")
            }
        }
    }

    /// Changes the working directory by path.
    pub fn chdir(
        &self,
        buffer: SharedBufferSequence,
        pending_child: Option<ProcessId>,
        dir: PathAnchor,
        path: &str,
        user: FileUser,
    ) -> Result<FileOperationResult<()>, Channel::Error> {
        self.write_file_buffer(buffer, path.as_bytes(), SHARED_BUFFER_SLOT_SIZE)?;
        self.change_cwd(FileRequest::Chdir {
            pending_child,
            dir,
            path: buffer,
            user,
        })
    }

    /// Changes the working directory to an open directory.
    pub fn fchdir(
        &self,
        pending_child: Option<ProcessId>,
        handle: ObjectHandle,
        user: FileUser,
    ) -> Result<FileOperationResult<()>, Channel::Error> {
        self.change_cwd(FileRequest::Fchdir {
            pending_child,
            handle,
            user,
        })
    }

    fn change_cwd(&self, request: FileRequest) -> Result<FileOperationResult<()>, Channel::Error> {
        match self.request_file(request)? {
            FileResponse::Chdir => Ok(Ok(())),
            FileResponse::Failed(error) => Ok(Err(error)),
            response => panic!("broker returned unexpected chdir response: {response:?}"),
        }
    }

    /// Reads the current working directory's name.
    ///
    /// # Panics
    /// Panics if the broker returns an invalid path or an unrelated response.
    pub fn getcwd(
        &self,
        pending_child: Option<ProcessId>,
        buffer: SharedBufferSequence,
    ) -> Result<FileOperationResult<String>, Channel::Error> {
        match self.request_file(FileRequest::GetCwd {
            pending_child,
            buffer,
        })? {
            FileResponse::GetCwd(response) => {
                Ok(Ok(self.read_path_response_buffer(buffer, response)?))
            }
            FileResponse::Failed(error) => Ok(Err(error)),
            response => panic!("broker returned unexpected getcwd response: {response:?}"),
        }
    }

    /// Reads status of the working directory itself.
    ///
    /// # Panics
    /// Panics if the broker returns an unrelated response.
    pub fn cwd_status(
        &self,
        pending_child: Option<ProcessId>,
    ) -> Result<FileOperationResult<FileStatus>, Channel::Error> {
        match self.request_file(FileRequest::CwdStatus(pending_child))? {
            FileResponse::CwdStatus(status) => Ok(Ok(status)),
            FileResponse::Failed(error) => Ok(Err(error)),
            response => panic!("broker returned unexpected cwd status response: {response:?}"),
        }
    }

    /// Changes timestamps of the working directory itself.
    ///
    /// # Panics
    /// Panics if the broker returns an unrelated response.
    pub fn set_cwd_times(
        &self,
        pending_child: Option<ProcessId>,
        user: FileUser,
        times: &SetFileTimes,
    ) -> Result<FileOperationResult<()>, Channel::Error> {
        match self.request_file(FileRequest::SetCwdTimes {
            pending_child,
            user,
            times: *times,
        })? {
            FileResponse::SetTimes => Ok(Ok(())),
            FileResponse::Failed(error) => Ok(Err(error)),
            response => panic!("broker returned unexpected cwd set-times response: {response:?}"),
        }
    }

    /// Records the regular file `handle` opens as the caller's executable.
    ///
    /// # Panics
    /// Panics if the broker returns an unrelated response.
    pub fn set_process_executable(
        &self,
        handle: ObjectHandle,
    ) -> Result<FileOperationResult<()>, Channel::Error> {
        match self.request_file(FileRequest::SetProcessExecutable(handle))? {
            FileResponse::SetProcessExecutable => Ok(Ok(())),
            FileResponse::Failed(error) => Ok(Err(error)),
            response => panic!("broker returned unexpected set-executable response: {response:?}"),
        }
    }

    fn write_path_query_buffer(
        &self,
        buffer: SharedBufferSequence,
        path: &str,
    ) -> Result<u32, Channel::Error> {
        if buffer.length() > SHARED_BUFFER_SLOT_SIZE {
            return Err(BrokerLocalError::Broker(ErrorCode::ResourceExhausted));
        }
        self.write_shared_buffer_at(buffer, 0, path.as_bytes());
        Ok(u32::try_from(path.len()).expect("path fits its shared-buffer sequence"))
    }

    fn read_path_response_buffer(
        &self,
        buffer: SharedBufferSequence,
        response: FilePathResponse,
    ) -> Result<String, Channel::Error> {
        assert!(
            response.length <= buffer.length(),
            "broker returned oversized file path"
        );
        let mut path = Vec::new();
        path.try_reserve_exact(response.length as usize)
            .map_err(|_| BrokerLocalError::Broker(ErrorCode::OutOfMemory))?;
        path.resize(response.length as usize, 0);
        self.read_shared_buffer(buffer, &mut path);
        Ok(String::from_utf8(path).expect("broker returned a non-UTF-8 file path"))
    }

    fn validate_file_buffer(
        &self,
        buffer: SharedBufferSequence,
        expected_length: usize,
        max_length: u32,
    ) -> Result<(), Channel::Error> {
        if buffer.length() > max_length {
            return Err(BrokerLocalError::Broker(ErrorCode::ResourceExhausted));
        }
        assert_eq!(
            expected_length,
            buffer.length() as usize,
            "shared data must match its buffer sequence"
        );
        let _ = buffer
            .descriptors(self.shared_buffers.layout())
            .expect("shared buffer sequence must identify valid slot ranges");
        Ok(())
    }

    pub(crate) fn write_file_buffer(
        &self,
        buffer: SharedBufferSequence,
        data: &[u8],
        max_length: u32,
    ) -> Result<(), Channel::Error> {
        if buffer.length() > max_length {
            return Err(BrokerLocalError::Broker(ErrorCode::ResourceExhausted));
        }
        self.write_shared_buffer(buffer, data);
        Ok(())
    }

    fn request_file(&self, request: FileRequest) -> Result<FileResponse, Channel::Error> {
        match self.request(BrokerOperation::File(request))? {
            BrokerResult::File(response) => Ok(response),
            BrokerResult::Error(error) => Err(BrokerLocalError::Broker(error)),
            response => panic!("broker returned unexpected file response: {response:?}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::sync::Arc;
    use core::{cell::RefCell, convert::Infallible};
    use litebox_broker_protocol::fs::{
        FileNodeInfo, FileType, OpenFileResponse, ReadFileResponse, SeekFileResponse,
        WriteFileResponse, encode_directory_entries,
    };
    use litebox_broker_protocol::message::{BrokerRequest, BrokerResponse};
    use litebox_broker_protocol::shared_buffer::{
        SHARED_BUFFER_POOL_SIZE, SHARED_BUFFER_SLOT_SIZE, SharedBufferSlotIndex,
    };
    use litebox_broker_transport::shared_memory::{SharedMemory, SharedMemoryError};
    use std::collections::VecDeque;
    use std::sync::Mutex;

    use crate::test_support::test_broker_local;

    const ROOT: FileUser = FileUser { user: 0, group: 0 };

    #[test]
    fn file_calls_stage_shared_data_and_preserve_file_errors() {
        let handle = ObjectHandle(7);
        let status = FileStatus {
            file_type: FileType::RegularFile,
            mode: FileMode::from_bits(0o600).unwrap(),
            size: 3,
            owner: ROOT,
            node_info: FileNodeInfo {
                dev: 1,
                ino: 2,
                rdev: None,
            },
            blksize: 4096,
            times: None,
        };
        let entries = [FileDirectoryEntry {
            name: "file".into(),
            file_type: FileType::RegularFile,
            ino_info: None,
        }];
        let directory_payload = encode_directory_entries(&entries).unwrap();
        let directory_response = ReadDirectoryResponse {
            length: u32::try_from(directory_payload.len()).unwrap(),
            first_index: 0,
            next_index: None,
        };
        let channel = ScriptedChannel::new([
            BrokerResult::File(FileResponse::Open(OpenFileResponse { handle })),
            BrokerResult::File(FileResponse::Write(WriteFileResponse { written: 3 })),
            BrokerResult::File(FileResponse::Read(ReadFileResponse { read: 2 })),
            BrokerResult::File(FileResponse::Seek(SeekFileResponse { offset: 0 })),
            BrokerResult::File(FileResponse::PathStatus(status)),
            BrokerResult::File(FileResponse::ReadDirectory(directory_response)),
            BrokerResult::File(FileResponse::Failed(FileError::NotForReading)),
            BrokerResult::File(FileResponse::IsTerminal(true)),
        ]);
        let memory = Arc::new(TestSharedMemory::new(SHARED_BUFFER_POOL_SIZE));
        memory
            .write(2 * SHARED_BUFFER_SLOT_SIZE as usize, &[4, 5])
            .unwrap();
        memory
            .write(4 * SHARED_BUFFER_SLOT_SIZE as usize, &directory_payload)
            .unwrap();
        let local = test_broker_local(channel, memory.clone());

        assert_eq!(
            local
                .open_file(
                    sequence([0], 5),
                    PathAnchor::None,
                    "/file",
                    ROOT,
                    FileAccessMode::ReadWrite,
                    FileOpenFlags::CREATE,
                    FileMode::from_bits(0o600).unwrap(),
                )
                .unwrap(),
            Ok(handle)
        );
        assert_eq!(
            local
                .write_file(handle, sequence([1], 3), b"abc", None, 3)
                .unwrap(),
            Ok(3)
        );
        let mut staged = [0; 3];
        memory
            .read(SHARED_BUFFER_SLOT_SIZE as usize, &mut staged)
            .unwrap();
        assert_eq!(staged, *b"abc");

        let mut output = [0; 2];
        assert_eq!(
            local
                .read_file(handle, sequence([2], 2), &mut output, Some(1), 2)
                .unwrap(),
            Ok(2)
        );
        assert_eq!(output, [4, 5]);
        assert_eq!(
            local
                .seek_file(handle, 0, FileSeekWhence::RelativeToBeginning)
                .unwrap(),
            Ok(0)
        );
        assert_eq!(
            local
                .path_file_status(sequence([3], 5), PathAnchor::None, "/file", ROOT, true)
                .unwrap(),
            Ok(status)
        );
        assert_eq!(
            local
                .read_directory(
                    handle,
                    sequence([4], directory_response.length),
                    DirectoryReadMode::List(0),
                )
                .unwrap(),
            Ok((directory_response, entries.into()))
        );
        assert_eq!(
            local.handle_file_status(handle).unwrap(),
            Err(FileError::NotForReading)
        );
        assert_eq!(local.is_terminal_file(handle).unwrap(), Ok(true));

        assert!(matches!(
            local.channel.sent_operations.borrow().as_slice(),
            [
                BrokerOperation::File(FileRequest::Open(OpenFileRequest { dir: PathAnchor::None, .. })),
                BrokerOperation::File(FileRequest::Write(_)),
                BrokerOperation::File(FileRequest::Read(_)),
                BrokerOperation::File(FileRequest::Seek(_)),
                BrokerOperation::File(FileRequest::PathStatus(_)),
                BrokerOperation::File(FileRequest::ReadDirectory(_)),
                BrokerOperation::File(FileRequest::HandleStatus(_)),
                BrokerOperation::File(FileRequest::IsTerminal(IsTerminalFileRequest {
                    handle: sent_handle,
                })),
            ] if *sent_handle == handle
        ));
    }

    #[test]
    fn mount_calls_stage_path_and_preserve_errors() {
        let user = FileUser { user: 2, group: 3 };
        let channel = ScriptedChannel::new([
            BrokerResult::File(FileResponse::Mount),
            BrokerResult::File(FileResponse::Failed(FileError::AccessNotAllowed)),
        ]);
        let memory = Arc::new(TestSharedMemory::new(SHARED_BUFFER_POOL_SIZE));
        let local = test_broker_local(channel, memory.clone());
        let buffer = sequence([1], 6);
        assert_eq!(local.mount_in_mem(buffer, "/mount", user).unwrap(), Ok(()));
        let mut staged = [0; 6];
        memory
            .read(SHARED_BUFFER_SLOT_SIZE as usize, &mut staged)
            .unwrap();
        assert_eq!(staged, *b"/mount");
        assert_eq!(
            local.mount_in_mem(buffer, "/mount", user).unwrap(),
            Err(FileError::AccessNotAllowed)
        );
        let request =
            BrokerOperation::File(FileRequest::Mount(MountFileRequest { path: buffer, user }));
        assert_eq!(request.shared_buffer(), Some(buffer));
        assert_eq!(
            local.channel.sent_operations.borrow().as_slice(),
            &[request.clone(), request]
        );
        let oversized = sequence([0, 1], SHARED_BUFFER_SLOT_SIZE + 1);
        assert!(matches!(
            local.mount_in_mem(oversized, "/mount", user),
            Err(BrokerLocalError::Broker(ErrorCode::ResourceExhausted))
        ));
        assert_eq!(local.channel.sent_operations.borrow().len(), 2);
    }

    #[test]
    fn rename_keeps_each_directory_with_its_path() {
        let channel = ScriptedChannel::new([BrokerResult::File(FileResponse::Rename)]);
        let memory = Arc::new(TestSharedMemory::new(SHARED_BUFFER_POOL_SIZE));
        let local = test_broker_local(channel, memory.clone());
        let paths = sequence([0], 7);
        let old_dir = PathAnchor::Object(ObjectHandle(5));
        let new_dir = PathAnchor::Cwd {
            pending_child: None,
        };

        assert_eq!(
            local
                .rename_file(paths, old_dir, "old", new_dir, "next", ROOT)
                .unwrap(),
            Ok(())
        );
        assert_eq!(
            local.channel.sent_operations.borrow().as_slice(),
            &[BrokerOperation::File(FileRequest::Rename(
                RenameFileRequest {
                    old_dir,
                    new_dir,
                    paths,
                    old_path_length: 3,
                    user: ROOT
                }
            ))]
        );
        let mut bytes = [0; 7];
        memory.read(0, &mut bytes).unwrap();
        assert_eq!(&bytes, b"oldnext");
    }

    #[test]
    fn file_time_calls_preserve_updates_and_errors() {
        use litebox_broker_protocol::fs::{FileTimeUpdate, FileTimestamp};

        let times = SetFileTimes {
            access: FileTimeUpdate::Omit,
            modify: FileTimeUpdate::Set(FileTimestamp {
                seconds: -1,
                nanoseconds: 999_999_999,
            }),
        };
        let handle = ObjectHandle(7);
        let user = FileUser { user: 2, group: 3 };
        let channel = ScriptedChannel::new([
            BrokerResult::File(FileResponse::SetTimes),
            BrokerResult::File(FileResponse::Failed(FileError::ReadOnlyFs)),
        ]);
        let memory = Arc::new(TestSharedMemory::new(SHARED_BUFFER_POOL_SIZE));
        let local = test_broker_local(channel, memory);
        assert_eq!(local.set_file_times(handle, user, &times).unwrap(), Ok(()));
        assert_eq!(
            local.set_file_times(handle, user, &times).unwrap(),
            Err(FileError::ReadOnlyFs)
        );
        let request = BrokerOperation::File(FileRequest::SetTimes(SetTimesFileRequest {
            handle,
            user,
            times,
        }));
        assert_eq!(
            local.channel.sent_operations.borrow().as_slice(),
            &[request.clone(), request]
        );
    }

    #[test]
    fn file_lock_calls_preserve_operations_and_contention() {
        let handle = ObjectHandle(7);
        let channel = ScriptedChannel::new([
            BrokerResult::File(FileResponse::Lock),
            BrokerResult::File(FileResponse::Failed(FileError::PathOnly)),
            BrokerResult::Error(ErrorCode::NonBlockingWouldBlock),
            BrokerResult::File(FileResponse::Lock),
        ]);
        let memory = Arc::new(TestSharedMemory::new(SHARED_BUFFER_POOL_SIZE));
        let local = test_broker_local(channel, memory);

        assert_eq!(
            local.lock_file(handle, FileLockOperation::Shared).unwrap(),
            Ok(())
        );
        assert_eq!(
            local
                .lock_file(handle, FileLockOperation::Exclusive)
                .unwrap(),
            Err(FileError::PathOnly)
        );
        assert!(matches!(
            local.lock_file(handle, FileLockOperation::Exclusive),
            Err(BrokerLocalError::Broker(ErrorCode::NonBlockingWouldBlock))
        ));
        assert_eq!(
            local.lock_file(handle, FileLockOperation::Unlock).unwrap(),
            Ok(())
        );
        assert_eq!(
            *local.channel.sent_operations.borrow(),
            [
                FileLockOperation::Shared,
                FileLockOperation::Exclusive,
                FileLockOperation::Exclusive,
                FileLockOperation::Unlock,
            ]
            .map(|operation| BrokerOperation::File(FileRequest::Lock(
                LockFileRequest { handle, operation }
            )))
        );
    }

    #[test]
    fn file_calls_reject_oversized_transfers_before_request() {
        let channel = ScriptedChannel::new([]);
        let memory = Arc::new(TestSharedMemory::new(SHARED_BUFFER_POOL_SIZE));
        let local = test_broker_local(channel, memory);
        let oversized = sequence([0], MAX_FILE_TRANSFER_SIZE + 1);

        assert!(matches!(
            local.read_file(ObjectHandle(1), oversized, &mut [], None, 0),
            Err(BrokerLocalError::Broker(ErrorCode::ResourceExhausted))
        ));
        assert!(matches!(
            local.write_file(ObjectHandle(1), oversized, &[], None, 0),
            Err(BrokerLocalError::Broker(ErrorCode::ResourceExhausted))
        ));
        assert!(local.channel.sent_operations.borrow().is_empty());
    }

    #[test]
    fn file_calls_stage_noncontiguous_multi_slot_data_in_order() {
        let length = SHARED_BUFFER_SLOT_SIZE as usize + 3;
        let channel = ScriptedChannel::new([
            BrokerResult::File(FileResponse::Write(WriteFileResponse {
                written: u32::try_from(length).unwrap(),
            })),
            BrokerResult::File(FileResponse::Read(ReadFileResponse {
                read: u32::try_from(length).unwrap(),
            })),
        ]);
        let memory = Arc::new(TestSharedMemory::new(SHARED_BUFFER_POOL_SIZE));
        let local = test_broker_local(channel, memory.clone());
        let data = (0..length)
            .map(|index| u8::try_from(index % 251).unwrap())
            .collect::<std::vec::Vec<_>>();
        let buffer = sequence([1, 3], u32::try_from(length).unwrap());

        assert_eq!(
            local
                .write_file(ObjectHandle(1), buffer, &data, None, length as u64)
                .unwrap(),
            Ok(length)
        );
        let mut first_slot = std::vec![0; SHARED_BUFFER_SLOT_SIZE as usize];
        memory
            .read(SHARED_BUFFER_SLOT_SIZE as usize, &mut first_slot)
            .unwrap();
        assert_eq!(first_slot, data[..SHARED_BUFFER_SLOT_SIZE as usize]);
        let mut second_slot = [0; 3];
        memory
            .read(3 * SHARED_BUFFER_SLOT_SIZE as usize, &mut second_slot)
            .unwrap();
        assert_eq!(second_slot, data[SHARED_BUFFER_SLOT_SIZE as usize..]);

        memory
            .write(
                4 * SHARED_BUFFER_SLOT_SIZE as usize,
                &data[..SHARED_BUFFER_SLOT_SIZE as usize],
            )
            .unwrap();
        memory
            .write(
                7 * SHARED_BUFFER_SLOT_SIZE as usize,
                &data[SHARED_BUFFER_SLOT_SIZE as usize..],
            )
            .unwrap();
        let mut output = std::vec![0; length];
        assert_eq!(
            local
                .read_file(
                    ObjectHandle(1),
                    sequence([4, 7], u32::try_from(length).unwrap()),
                    &mut output,
                    None,
                    length as u64,
                )
                .unwrap(),
            Ok(length)
        );
        assert_eq!(output, data);
    }

    fn sequence<const N: usize>(slots: [u32; N], length: u32) -> SharedBufferSequence {
        let slots = slots.map(SharedBufferSlotIndex);
        SharedBufferSequence::new(&slots, length).unwrap()
    }

    #[derive(Clone)]
    struct TestSharedMemory(Arc<Mutex<std::vec::Vec<u8>>>);

    impl TestSharedMemory {
        fn new(length: usize) -> Self {
            Self(Arc::new(Mutex::new(std::vec![0; length])))
        }
    }

    impl SharedMemory for TestSharedMemory {
        fn len(&self) -> usize {
            self.0.lock().unwrap().len()
        }

        fn read(
            &self,
            offset: usize,
            destination: &mut [u8],
        ) -> core::result::Result<(), SharedMemoryError> {
            let memory = self.0.lock().unwrap();
            let end = offset
                .checked_add(destination.len())
                .ok_or(SharedMemoryError::InvalidRange)?;
            destination.copy_from_slice(
                memory
                    .get(offset..end)
                    .ok_or(SharedMemoryError::InvalidRange)?,
            );
            Ok(())
        }

        fn write(
            &self,
            offset: usize,
            source: &[u8],
        ) -> core::result::Result<(), SharedMemoryError> {
            let mut memory = self.0.lock().unwrap();
            let end = offset
                .checked_add(source.len())
                .ok_or(SharedMemoryError::InvalidRange)?;
            memory
                .get_mut(offset..end)
                .ok_or(SharedMemoryError::InvalidRange)?
                .copy_from_slice(source);
            Ok(())
        }
    }

    struct ScriptedChannel {
        results: RefCell<VecDeque<BrokerResult>>,
        sent_operations: RefCell<std::vec::Vec<BrokerOperation>>,
    }

    impl ScriptedChannel {
        fn new(results: impl IntoIterator<Item = BrokerResult>) -> Self {
            Self {
                results: RefCell::new(results.into_iter().collect()),
                sent_operations: RefCell::new(std::vec::Vec::new()),
            }
        }
    }

    impl LocalCallChannel for ScriptedChannel {
        type Error = Infallible;

        fn call(
            &self,
            request: BrokerRequest,
        ) -> core::result::Result<BrokerResponse, Self::Error> {
            self.sent_operations.borrow_mut().push(request.operation);
            Ok(BrokerResponse {
                request_id: request.request_id,
                result: self.results.borrow_mut().pop_front().unwrap(),
            })
        }
    }
}
