import pytest
import requests
import json
import os
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import quote
from tests.config import USER
from seaserv import seafile_api as api
from requests_toolbelt import MultipartEncoder

file_name = 'file.txt'
file_name_not_replaced = 'file (1).txt'
file_path = os.getcwd() + '/' + file_name
file_content = 'File content.\r\n'
file_size = len(file_content)

resumable_file_name = 'resumable.txt'
resumable_test_file_name = 'test/resumable.txt'
chunked_part1_name = 'part1.txt'
chunked_part2_name = 'part2.txt'
chunked_part1_path = os.getcwd() + '/' + chunked_part1_name
chunked_part2_path = os.getcwd() + '/' + chunked_part2_name
chunked_part1_content = 'First line.\r\n'
chunked_part2_content = 'Second line.\r\n'
total_size = len(chunked_part1_content) + len(chunked_part2_content)

#File_id is not used when upload files, but
#the argument obj_id of get_fileserver_access_token shouldn't be NULL.
file_id = '0000000000000000000000000000000000000000'

def create_test_file():
    fp = open(file_path, 'w')
    fp.close()
    fp = open(chunked_part1_path, 'w')
    fp.close()
    fp = open(chunked_part2_path, 'w')
    fp.close()

def create_test_dir(repo, dir_name):
    parent_dir = '/'
    api.post_dir(repo.id,parent_dir,dir_name,USER)

def assert_upload_response(response, replace, file_exist):
    assert response.status_code == 200
    response_json = response.json()
    assert response_json[0]['size'] == 0
    assert response_json[0]['id'] == file_id
    if file_exist and not replace:
        assert response_json[0]['name'] == file_name_not_replaced
    else:
        assert response_json[0]['name'] == file_name

def assert_resumable_upload_response(response, repo_id, file_name, upload_complete):
    assert response.status_code == 200
    if not upload_complete:
        assert response.text == '{"success": true}'
        offset = api.get_upload_tmp_file_offset(repo_id, '/' + file_name)
        assert offset == len(chunked_part1_content)
    else:
        response_json = response.json()
        assert response_json[0]['size'] == total_size
        new_file_id = response_json[0]['id']
        assert len(new_file_id) == 40 and new_file_id != file_id
        assert response_json[0]['name'] == resumable_file_name

def assert_update_response(response, is_json):
    assert response.status_code == 200
    if is_json:
        response_json = response.json()
        assert response_json[0]['size'] == file_size
        new_file_id = response_json[0]['id']
        assert len(new_file_id) == 40 and new_file_id != file_id
        assert response_json[0]['name'] == file_name
    else:
        new_file_id = response.text
        assert len(new_file_id) == 40 and new_file_id != file_id

def request_resumable_upload(filepath, headers,upload_url_base,parent_dir,is_ajax):
    write_file(chunked_part1_path, chunked_part1_content)
    write_file(chunked_part2_path, chunked_part2_content)

    m = MultipartEncoder(
            fields={
                    'parent_dir': parent_dir,
                    'file': (resumable_file_name, open(filepath, 'rb'), 'application/octet-stream')
            })
    params = {'ret-json':'1'}
    headers["Content-type"] = m.content_type
    if is_ajax:
        response = requests.post(upload_url_base, headers = headers,
                             data = m)
    else:
        response = requests.post(upload_url_base, headers = headers,
                             data = m, params = params)
    return response

def write_file(file_path, file_content):
    fp = open(file_path, 'w')
    fp.write(file_content)
    fp.close()

def del_repo_files(repo_id):
    api.del_file(repo_id, '/', '[\"'+file_name+'\"]', USER)
    api.del_file(repo_id, '/', '[\"'+file_name_not_replaced+'\"]', USER)
    api.del_file(repo_id, '/', '[\"subdir\"]', USER)
    api.del_file(repo_id, '/', '[\"'+resumable_file_name+'\"]', USER)

def del_local_files():
    os.remove(file_path)
    os.remove(chunked_part1_path)
    os.remove(chunked_part2_path)

def test_ajax(repo):
    create_test_file()
    create_test_dir(repo,'test')
    obj_id = '{"parent_dir":"/"}'

    #test upload file to test dir.
    token = api.get_fileserver_access_token(repo.id, obj_id, 'upload', USER, False)
    upload_url_base = 'http://127.0.0.1:8082/upload-aj/'+ token
    m = MultipartEncoder(
            fields={
                    'parent_dir': '/test',
                    'file': (file_name, open(file_path, 'rb'), 'application/octet-stream')
            })
    response = requests.post(upload_url_base,
                             data = m, headers = {'Content-Type': m.content_type})
    assert response.status_code == 403

    #test upload file to root dir.
    token = api.get_fileserver_access_token(repo.id, obj_id, 'upload', USER, False)
    upload_url_base = 'http://127.0.0.1:8082/upload-aj/'+ token
    m = MultipartEncoder(
            fields={
                    'parent_dir': '/',
                    'file': (file_name, open(file_path, 'rb'), 'application/octet-stream')
            })
    response = requests.post(upload_url_base,
                             data = m, headers = {'Content-Type': m.content_type})
    assert_upload_response(response, False, False)

    time.sleep (1.5)
    repo_size = api.get_repo_size (repo.id)
    assert repo_size == 0

    #test upload file to test dir when file already exists.
    m = MultipartEncoder(
            fields={
                    'parent_dir': '/test',
                    'file': (file_name, open(file_path, 'rb'), 'application/octet-stream')
            })
    response = requests.post(upload_url_base,
                             data = m, headers = {'Content-Type': m.content_type})
    assert response.status_code == 403

    #test upload file to root dir when file already exists.
    m = MultipartEncoder(
            fields={
                    'parent_dir': '/',
                    'file': (file_name, open(file_path, 'rb'), 'application/octet-stream')
            })
    response = requests.post(upload_url_base,
                             data = m, headers = {'Content-Type': m.content_type})
    assert_upload_response(response, False, True)

    time.sleep (1.5)
    repo_size = api.get_repo_size (repo.id)
    assert repo_size == 0

    #test upload file to subdir whose parent is test dir.
    m = MultipartEncoder(
            fields={
                    'parent_dir': '/test',
                    'relative_path':'subdir',
                    'file': (file_name, open(file_path, 'rb'), 'application/octet-stream')
            })
    response = requests.post(upload_url_base,
                             data = m, headers = {'Content-Type': m.content_type})
    assert response.status_code == 403
    #test upload file to subdir whose parent is root dir.
    m = MultipartEncoder(
            fields={
                    'parent_dir': '/',
                    'relative_path':'subdir',
                    'file': (file_name, open(file_path, 'rb'), 'application/octet-stream')
            })
    response = requests.post(upload_url_base,
                             data = m, headers = {'Content-Type': m.content_type})
    assert_upload_response(response, False, False)

    time.sleep (1.5)
    repo_size = api.get_repo_size (repo.id)
    assert repo_size == 0

    #test upload file to subdir whose parent is test dir when file already exists.
    m = MultipartEncoder(
            fields={
                    'parent_dir': '/test',
                    'relative_path':'subdir',
                    'file': (file_name, open(file_path, 'rb'), 'application/octet-stream')
            })
    response = requests.post(upload_url_base,
                             data = m, headers = {'Content-Type': m.content_type})
    assert response.status_code == 403

    #test upload file to subdir whose parent is root dir when file already exists.
    m = MultipartEncoder(
            fields={
                    'parent_dir': '/',
                    'relative_path':'subdir',
                    'file': (file_name, open(file_path, 'rb'), 'application/octet-stream')
            })
    response = requests.post(upload_url_base,
                             data = m, headers = {'Content-Type': m.content_type})
    assert_upload_response(response, False, True)

    time.sleep (1.5)
    repo_size = api.get_repo_size (repo.id)
    assert repo_size == 0

    #test resumable upload file to test dir
    parent_dir = '/test'
    headers = {'Content-Range':'bytes 0-{}/{}'.format(str(len(chunked_part1_content) - 1),
                                                      str(total_size)),
               'Content-Disposition':'attachment; filename=\"{}\"'.format(resumable_file_name)}
    response = request_resumable_upload(chunked_part1_path, headers, upload_url_base, parent_dir, True)
    assert_resumable_upload_response(response, repo.id,
                                     resumable_test_file_name, False)

    headers = {'Content-Range':'bytes {}-{}/{}'.format(str(len(chunked_part1_content)),
                                                       str(total_size - 1),
                                                       str(total_size)),
               'Content-Disposition':'attachment; filename=\"{}\"'.format(resumable_file_name)}
    response = request_resumable_upload(chunked_part2_path, headers, upload_url_base, parent_dir, True)
    assert response.status_code == 403

    #test resumable upload file to root dir
    parent_dir = '/'
    headers = {'Content-Range':'bytes 0-{}/{}'.format(str(len(chunked_part1_content) - 1),
                                                      str(total_size)),
               'Content-Disposition':'attachment; filename=\"{}\"'.format(resumable_file_name)}
    response = request_resumable_upload(chunked_part1_path, headers, upload_url_base, parent_dir, True)
    assert_resumable_upload_response(response, repo.id,
                                     resumable_file_name, False)

    repo_size = api.get_repo_size (repo.id)
    assert repo_size == 0

    headers = {'Content-Range':'bytes {}-{}/{}'.format(str(len(chunked_part1_content)),
                                                       str(total_size - 1),
                                                       str(total_size)),
               'Content-Disposition':'attachment; filename=\"{}\"'.format(resumable_file_name)}
    response = request_resumable_upload(chunked_part2_path, headers, upload_url_base, parent_dir, True)
    assert_resumable_upload_response(response, repo.id,
                                     resumable_file_name, True)

    time.sleep (2)
    repo_size = api.get_repo_size (repo.id)
    assert repo_size == total_size

    #test update file.
    write_file(file_path, file_content)
    token = api.get_fileserver_access_token(repo.id, obj_id, 'update', USER, False)
    update_url_base = 'http://127.0.0.1:8082/update-aj/' + token
    m = MultipartEncoder(
            fields={
                    'target_file': '/' + file_name,
                    'file': (file_name, open(file_path, 'rb'), 'application/octet-stream')
            })
    response = requests.post(update_url_base,
                             data = m, headers = {'Content-Type': m.content_type})
    assert_update_response(response, True)

    time.sleep (1.5)
    repo_size = api.get_repo_size (repo.id)
    assert repo_size == total_size + file_size

    time.sleep(1)
    del_repo_files(repo.id)
    del_local_files()

@pytest.mark.parametrize('endpoint', ['upload-api', 'upload-blks-api'])
@pytest.mark.parametrize('ignore_replace,replace', [
    (True, '1'),
    (True, '2'),
    (False, '1'),
    (None, '1'),
])
def test_upload_ignore_replace(repo, endpoint, ignore_replace, replace):
    def upload(endpoint, token_options, fields, params):
        token = api.get_fileserver_access_token(
            repo.id, json.dumps(token_options), 'upload', USER, False)
        url = 'http://127.0.0.1:8082/{}/{}'.format(endpoint, token)
        encoder = MultipartEncoder(fields=fields)
        response = requests.post(url, params=params, data=encoder,
                                 headers={'Content-Type': encoder.content_type},
                                 timeout=30)
        assert response.status_code == 200, response.text

    token_options = {'parent_dir': '/'}
    upload('upload-api', token_options, {
        'parent_dir': '/',
        'file': (file_name, b'original content', 'application/octet-stream'),
    }, {})
    original_id = api.get_dirent_by_path(repo.id, '/' + file_name).obj_id
    assert original_id and original_id != file_id

    if ignore_replace is not None:
        token_options['ignore_replace'] = ignore_replace
    fields = {'parent_dir': '/', 'replace': replace}
    params = {}
    if endpoint == 'upload-blks-api':
        fields.update(file_name=file_name, file_size='0', blockids='[]')
        params['commitonly'] = '1'
    else:
        fields['file'] = (file_name, b'', 'application/octet-stream')
    upload(endpoint, token_options, fields, params)

    if ignore_replace:
        assert api.get_dirent_by_path(repo.id, '/' + file_name).obj_id == original_id
        assert api.get_dirent_by_path(repo.id, '/' + file_name_not_replaced).obj_id == file_id
    else:
        assert api.get_dirent_by_path(repo.id, '/' + file_name).obj_id == file_id


def test_api(repo):
    create_test_file()
    params = {'ret-json':'1'}
    obj_id = '{"parent_dir":"/"}'
    create_test_dir(repo,'test')
    #test upload file to test dir instead of  root dir.
    token = api.get_fileserver_access_token(repo.id, obj_id, 'upload', USER, False)
    upload_url_base = 'http://127.0.0.1:8082/upload-api/' + token
    m = MultipartEncoder(
            fields={
                    'parent_dir': '/test',
                    'file': (file_name, open(file_path, 'rb'), 'application/octet-stream')
            })
    response = requests.post(upload_url_base, params = params,
                             data = m, headers = {'Content-Type': m.content_type})
    assert response.status_code == 403

    #test upload file to root dir.
    params = {'ret-json':'1'}
    token = api.get_fileserver_access_token(repo.id, obj_id, 'upload', USER, False)
    upload_url_base = 'http://127.0.0.1:8082/upload-api/' + token
    m = MultipartEncoder(
            fields={
                    'parent_dir': '/',
                    'file': (file_name, open(file_path, 'rb'), 'application/octet-stream')
            })
    response = requests.post(upload_url_base, params = params,
                             data = m, headers = {'Content-Type': m.content_type})
    assert_upload_response(response, False, False)

    time.sleep (1.5)
    repo_size = api.get_repo_size (repo.id)
    assert repo_size == 0

    #test upload file to test dir instead of root dir when file already exists and replace is set.
    params = {'ret-json':'1'}
    m = MultipartEncoder(
            fields={
                    'parent_dir': '/test',
                    'replace': '1',
                    'file': (file_name, open(file_path, 'rb'), 'application/octet-stream')
            })
    response = requests.post(upload_url_base, params = params,
                             data = m, headers = {'Content-Type': m.content_type})
    assert response.status_code == 403

    #test upload file to root dir when file already exists and replace is set.
    params = {'ret-json':'1'}
    m = MultipartEncoder(
            fields={
                    'parent_dir': '/',
                    'replace': '1',
                    'file': (file_name, open(file_path, 'rb'), 'application/octet-stream')
            })
    response = requests.post(upload_url_base, params = params,
                             data = m, headers = {'Content-Type': m.content_type})
    assert_upload_response(response, True, True)

    time.sleep (1.5)
    repo_size = api.get_repo_size (repo.id)
    assert repo_size == 0

    #test upload file to test dir instead of root dir when file already exists and replace is unset.
    params = {'ret-json':'1'}
    m = MultipartEncoder(
            fields={
                    'parent_dir': '/test',
                    'file': (file_name, open(file_path, 'rb'), 'application/octet-stream')
            })
    response = requests.post(upload_url_base, params = params,
                             data = m, headers = {'Content-Type': m.content_type})
    assert response.status_code == 403

    #test upload file to root dir when file already exists and replace is unset.
    params = {'ret-json':'1'}
    m = MultipartEncoder(
            fields={
                    'parent_dir': '/',
                    'file': (file_name, open(file_path, 'rb'), 'application/octet-stream')
            })
    response = requests.post(upload_url_base, params = params,
                             data = m, headers = {'Content-Type': m.content_type})
    assert_upload_response(response, False, True)

    time.sleep (1.5)
    repo_size = api.get_repo_size (repo.id)
    assert repo_size == 0

    #test upload the file to subdir whose parent is test.
    params = {'ret-json':'1'}
    m = MultipartEncoder(
            fields={
                    'parent_dir': '/test',
                    'relative_path': 'subdir',
                    'file': (file_name, open(file_path, 'rb'), 'application/octet-stream')
            })
    response = requests.post(upload_url_base, params = params,
                             data = m, headers = {'Content-Type': m.content_type})
    assert response.status_code == 403

    #test upload the file to subdir.
    params = {'ret-json':'1'}
    m = MultipartEncoder(
            fields={
                    'parent_dir': '/',
                    'relative_path': 'subdir',
                    'file': (file_name, open(file_path, 'rb'), 'application/octet-stream')
            })
    response = requests.post(upload_url_base, params = params,
                             data = m, headers = {'Content-Type': m.content_type})
    assert_upload_response(response, False, False)

    time.sleep (1.5)
    repo_size = api.get_repo_size (repo.id)
    assert repo_size == 0

    #test upload the file to subdir whose parent is test when file already exists and replace is set.
    params = {'ret-json':'1'}
    m = MultipartEncoder(
            fields={
                    'parent_dir': '/test',
                    'relative_path': 'subdir',
                    'replace': '1',
                    'file': (file_name, open(file_path, 'rb'), 'application/octet-stream')
            })
    response = requests.post(upload_url_base, params = params,
                             data = m, headers = {'Content-Type': m.content_type})
    assert response.status_code == 403

    #test upload the file to subdir when file already exists and replace is set.
    params = {'ret-json':'1'}
    m = MultipartEncoder(
            fields={
                    'parent_dir': '/',
                    'relative_path': 'subdir',
                    'replace': '1',
                    'file': (file_name, open(file_path, 'rb'), 'application/octet-stream')
            })
    response = requests.post(upload_url_base, params = params,
                             data = m, headers = {'Content-Type': m.content_type})
    assert_upload_response(response, True, True)

    time.sleep (1.5)
    repo_size = api.get_repo_size (repo.id)
    assert repo_size == 0

    #unset test upload the file to subdir whose parent is test dir when file already exists and replace is unset.
    params = {'ret-json':'1'}
    m = MultipartEncoder(
            fields={
                    'parent_dir': '/test',
                    'relative_path': 'subdir',
                    'file': (file_name, open(file_path, 'rb'), 'application/octet-stream')
            })
    response = requests.post(upload_url_base, params = params,
                             data = m, headers = {'Content-Type': m.content_type})
    assert response.status_code == 403

    #unset test upload the file to subdir when file already exists and replace is unset.
    params = {'ret-json':'1'}
    m = MultipartEncoder(
            fields={
                    'parent_dir': '/',
                    'relative_path': 'subdir',
                    'file': (file_name, open(file_path, 'rb'), 'application/octet-stream')
            })
    response = requests.post(upload_url_base, params = params,
                             data = m, headers = {'Content-Type': m.content_type})
    assert_upload_response(response, False, True)

    time.sleep (1.5)
    repo_size = api.get_repo_size (repo.id)
    assert repo_size == 0

    #test resumable upload file to test
    parent_dir = '/test'
    headers = {'Content-Range':'bytes 0-{}/{}'.format(str(len(chunked_part1_content) - 1),
                                                      str(total_size)),
               'Content-Disposition':'attachment; filename=\"{}\"'.format(resumable_file_name)}
    response = request_resumable_upload(chunked_part1_path, headers, upload_url_base, parent_dir, False)
    assert_resumable_upload_response(response, repo.id,
                                     resumable_test_file_name, False)

    time.sleep (1.5)
    repo_size = api.get_repo_size (repo.id)
    assert repo_size == 0

    headers = {'Content-Range':'bytes {}-{}/{}'.format(str(len(chunked_part1_content)),
                                                       str(total_size - 1),
                                                       str(total_size)),
               'Content-Disposition':'attachment; filename=\"{}\"'.format(resumable_file_name)}
    response = request_resumable_upload(chunked_part2_path, headers, upload_url_base, parent_dir, False)
    assert response.status_code == 403

    #test resumable upload file to root dir
    parent_dir = '/'
    headers = {'Content-Range':'bytes 0-{}/{}'.format(str(len(chunked_part1_content) - 1),
                                                      str(total_size)),
               'Content-Disposition':'attachment; filename=\"{}\"'.format(resumable_file_name)}
    response = request_resumable_upload(chunked_part1_path,headers, upload_url_base,parent_dir, False)
    assert_resumable_upload_response(response, repo.id,
                                     resumable_file_name, False)

    repo_size = api.get_repo_size (repo.id)
    assert repo_size == 0

    headers = {'Content-Range':'bytes {}-{}/{}'.format(str(len(chunked_part1_content)),
                                                       str(total_size - 1),
                                                       str(total_size)),
               'Content-Disposition':'attachment; filename=\"{}\"'.format(resumable_file_name)}
    response = request_resumable_upload(chunked_part2_path, headers, upload_url_base, parent_dir, False)
    assert_resumable_upload_response(response, repo.id,
                                     resumable_file_name, True)

    time.sleep (1.5)
    repo_size = api.get_repo_size (repo.id)
    assert repo_size == total_size

    #test update file.
    write_file(file_path, file_content)
    token = api.get_fileserver_access_token(repo.id, obj_id, 'update', USER, False)
    update_url_base = 'http://127.0.0.1:8082/update-api/' + token
    m = MultipartEncoder(
            fields={
                    'target_file': '/' + file_name,
                    'file': (file_name, open(file_path, 'rb'), 'application/octet-stream')
            })
    response = requests.post(update_url_base,
                             data = m, headers = {'Content-Type': m.content_type})
    assert_update_response(response, False)

    time.sleep (1.5)
    repo_size = api.get_repo_size (repo.id)
    assert repo_size == total_size + file_size

    time.sleep(1)
    del_repo_files(repo.id)
    del_local_files()

@pytest.mark.parametrize('operation,is_ajax', [('upload', True), ('upload', False), ('update', False)])
def test_resumable_file_mtime_changed(repo, operation, is_ajax):
    name = 'resumable-mtime.txt'
    path = '/' + name
    old_chunk = b'old content'
    new_chunk = b'new content'
    tail = b' remaining content'
    initial_mtime = '2023-09-27T18:18:25+08:00'
    mtime = '2023-09-27T18:18:26+08:00'
    timestamp = 1695809906
    size = len(new_chunk) + len(tail)

    if operation == 'update':
        assert api.post_empty_file(repo.id, '/', name, USER) == 0

    token = api.get_fileserver_access_token(
        repo.id, '{"parent_dir":"/"}', operation, USER, False)
    endpoint = operation + ('-aj' if is_ajax else '-api')
    url = 'http://127.0.0.1:8082/' + endpoint + '/' + token

    def upload_chunk(content, offset, file_mtime):
        fields = {'parent_dir': '/'} if operation == 'upload' else {'target_file': path}
        if file_mtime is not None:
            fields['file_mtime'] = file_mtime
        fields['file'] = (name, content, 'application/octet-stream')
        encoder = MultipartEncoder(fields=fields)
        return requests.post(url, data=encoder, params={'ret-json': '1'}, headers={
            'Content-Type': encoder.content_type,
            'Content-Disposition': 'attachment; filename="{}"'.format(name),
            'Content-Range': 'bytes {}-{}/{}'.format(offset, offset + len(content) - 1, size),
        })

    assert upload_chunk(old_chunk, 0, initial_mtime).status_code == 200
    # Omitting file_mtime preserves the existing resumable-upload behavior.
    assert api.get_upload_tmp_file_offset(repo.id, path) == len(old_chunk)
    assert api.get_upload_tmp_file_offset(repo.id, path, timestamp - 1) == len(old_chunk)

    # Changed content, or an old upload without an attribute, must restart.
    assert api.get_upload_tmp_file_offset(repo.id, path, timestamp) == 0
    assert api.get_upload_tmp_file_offset(repo.id, path) == 0
    assert upload_chunk(new_chunk, 0, mtime).status_code == 200
    assert api.get_upload_tmp_file_offset(repo.id, path, timestamp) == len(new_chunk)
    assert upload_chunk(tail, len(new_chunk), mtime).status_code == 200

    file_id = api.get_file_id_by_path(repo.id, path)
    token = api.get_fileserver_access_token(repo.id, file_id, 'download', USER, False)
    response = requests.get('http://127.0.0.1:8082/files/' + token + '/' + name)
    assert response.status_code == 200
    assert response.content == new_chunk + tail


def test_ajax_mtime(repo):
    create_test_file()
    obj_id = '{"parent_dir":"/"}'
    mtime = '2023-09-27T18:18:25+08:00'

    token = api.get_fileserver_access_token(repo.id, obj_id, 'upload', USER, False)
    upload_url_base = 'http://127.0.0.1:8082/upload-aj/'+ token
    m = MultipartEncoder(
            fields={
                    'parent_dir': '/',
                    'last_modify': mtime,
                    'file': (file_name, open(file_path, 'rb'), 'application/octet-stream')
            })
    response = requests.post(upload_url_base,
                             data = m, headers = {'Content-Type': m.content_type})
    assert_upload_response(response, False, False)

    dent = api.get_dirent_by_path(repo.id, '/' + file_name)

    assert dent.mtime == 1695809905

def test_api_mtime(repo):
    create_test_file()
    params = {'ret-json':'1'}
    obj_id = '{"parent_dir":"/"}'
    mtime = '2023-09-27T18:18:25+08:00'

    token = api.get_fileserver_access_token(repo.id, obj_id, 'upload', USER, False)
    upload_url_base = 'http://127.0.0.1:8082/upload-api/' + token
    m = MultipartEncoder(
            fields={
                    'parent_dir': '/',
                    'last_modify': mtime,
                    'file': (file_name, open(file_path, 'rb'), 'application/octet-stream')
            })
    response = requests.post(upload_url_base, params = params,
                             data = m, headers = {'Content-Type': m.content_type})
    assert_upload_response(response, False, False)

    dent = api.get_dirent_by_path(repo.id, '/' + file_name)

    assert dent.mtime == 1695809905

@pytest.mark.parametrize('is_ajax', [True, False])
@pytest.mark.parametrize('mtime_list,expected_mtimes', [
    pytest.param(
        '2023-09-27T18:18:25+08:00,2023-09-27T18:18:26+08:00',
        [1695809905, 1695809906], id='comma-separated'),
    pytest.param(
        ' \t2023-09-27T18:18:25+08:00 ,\t2023-09-27T18:18:26+08:00 ',
        [1695809905, 1695809906], id='optional-whitespace'),
    pytest.param(
        ',2023-09-27T18:18:26+08:00',
        [None, 1695809906], id='empty-first-item'),
    pytest.param(
        '2023-09-27T18:18:25+08:00,',
        [1695809905, None], id='empty-last-item'),
    pytest.param(
        'invalid,2023-09-27T18:18:26+08:00',
        [None, 1695809906], id='invalid-item'),
    pytest.param(
        '2023-09-27T18:18:25+08:00',
        [None, None], id='count-mismatch'),
    pytest.param(
        '["2023-09-27T18:18:25+08:00","2023-09-27T18:18:26+08:00"]',
        [None, None], id='json-not-supported'),
])
def test_multi_upload_mtime_list(repo, is_ajax, mtime_list, expected_mtimes):
    names = ['first.txt', 'second.txt']
    token = api.get_fileserver_access_token(
        repo.id, '{"parent_dir":"/"}', 'upload', USER, False)
    endpoint = 'upload-aj' if is_ajax else 'upload-api'
    url = 'http://127.0.0.1:8082/{}/{}'.format(endpoint, token)
    encoder = MultipartEncoder(fields=[
        ('parent_dir', '/'),
        ('last_modify_list', mtime_list),
        ('file', (names[0], b'first content', 'application/octet-stream')),
        ('file', (names[1], b'second content', 'application/octet-stream')),
    ])
    started = int(time.time())
    response = requests.post(url, params={'ret-json': '1'}, data=encoder,
                             headers={'Content-Type': encoder.content_type},
                             timeout=30)
    finished = int(time.time())
    assert response.status_code == 200, response.text
    assert {item['name'] for item in response.json()} == set(names)
    for name, expected in zip(names, expected_mtimes):
        dent = api.get_dirent_by_path(repo.id, '/' + name)
        assert dent is not None
        if expected is None:
            assert started <= dent.mtime <= finished
        else:
            assert dent.mtime == expected


@pytest.mark.parametrize('is_ajax', [True, False])
def test_resumable_upload_offset_invalid(repo, is_ajax):
    create_test_file()
    obj_id = '{"parent_dir":"/"}'
    token = api.get_fileserver_access_token(repo.id, obj_id, 'upload', USER, False)
    if is_ajax:
        upload_url_base = 'http://127.0.0.1:8082/upload-aj/' + token
    else:
        upload_url_base = 'http://127.0.0.1:8082/upload-api/' + token
    parent_dir = '/'

    # 1. When temp file does not exist, upload chunk with offset != 0 (e.g. uploading chunk 2 first)
    headers = {
        'Content-Range': 'bytes {}-{}/{}'.format(
            str(len(chunked_part1_content)), str(total_size - 1), str(total_size)
        ),
        'Content-Disposition': 'attachment; filename="{}"'.format(resumable_file_name),
    }
    response = request_resumable_upload(
        chunked_part2_path, headers, upload_url_base, parent_dir, is_ajax
    )
    assert response.status_code == 400
    assert 'Upload offset is invalid' in response.text

    # 2. Upload first chunk normally (offset == 0)
    headers = {
        'Content-Range': 'bytes 0-{}/{}'.format(
            str(len(chunked_part1_content) - 1), str(total_size)
        ),
        'Content-Disposition': 'attachment; filename="{}"'.format(resumable_file_name),
    }
    response = request_resumable_upload(
        chunked_part1_path, headers, upload_url_base, parent_dir, is_ajax
    )
    assert_resumable_upload_response(
        response, repo.id, resumable_file_name, False
    )

    # 3. When temp file already exists, upload chunk with offset != temp file size.
    # Re-upload chunk 1 (offset == 0, while temp file size == len(chunked_part1_content))
    headers = {
        'Content-Range': 'bytes 0-{}/{}'.format(
            str(len(chunked_part1_content) - 1), str(total_size)
        ),
        'Content-Disposition': 'attachment; filename="{}"'.format(resumable_file_name),
    }
    response = request_resumable_upload(
        chunked_part1_path, headers, upload_url_base, parent_dir, is_ajax
    )
    assert response.status_code == 400
    assert 'Upload offset is invalid' in response.text

    # 4. Upload chunk with offset > temp file size
    headers = {
        'Content-Range': 'bytes {}-{}/{}'.format(
            str(len(chunked_part1_content) + 5), str(total_size - 1), str(total_size)
        ),
        'Content-Disposition': 'attachment; filename="{}"'.format(resumable_file_name),
    }
    response = request_resumable_upload(
        chunked_part2_path, headers, upload_url_base, parent_dir, is_ajax
    )
    assert response.status_code == 400
    assert 'Upload offset is invalid' in response.text

    # 5. Upload second chunk with correct offset (offset == len(chunked_part1_content))
    headers = {
        'Content-Range': 'bytes {}-{}/{}'.format(
            str(len(chunked_part1_content)), str(total_size - 1), str(total_size)
        ),
        'Content-Disposition': 'attachment; filename="{}"'.format(resumable_file_name),
    }
    response = request_resumable_upload(
        chunked_part2_path, headers, upload_url_base, parent_dir, is_ajax
    )
    assert_resumable_upload_response(
        response, repo.id, resumable_file_name, True
    )

    time.sleep(1.5)
    repo_size = api.get_repo_size(repo.id)
    assert repo_size == total_size

    time.sleep(1)
    del_repo_files(repo.id)
    del_local_files()


def _require_go_fileserver_preconditions():
    resp = requests.options('http://127.0.0.1:8082/upload-aj/precondition-probe')
    allow_headers = resp.headers.get('Access-Control-Allow-Headers', '').lower()
    if 'if-none-match' not in allow_headers:
        pytest.skip('If-None-Match requires Go fileserver (use_go_fileserver = true)')


def _upload(url, name, content, headers=None, **fields):
    form = {'parent_dir': '/', 'file': (name, content, 'text/plain')}
    form.update(fields)
    m = MultipartEncoder(fields=form)
    h = {'Content-Type': m.content_type}
    h.update(headers or {})
    return requests.post(url, headers=h, data=m, params={'ret-json': '1'})


def test_upload_if_none_match(repo):
    _require_go_fileserver_preconditions()

    obj_id = '{"parent_dir":"/"}'
    token = api.get_fileserver_access_token(repo.id, obj_id, 'upload', USER, False)
    url = 'http://127.0.0.1:8082/upload-api/' + token
    inm = {'If-None-Match': '*'}

    # Free name: created. Same name again: 412 even with replace=1, content untouched.
    r = _upload(url, 'cond.txt', b'v1', inm)
    assert r.status_code == 200
    assert r.json()[0]['name'] == 'cond.txt'
    assert _upload(url, 'cond.txt', b'v2', inm).status_code == 412
    assert _upload(url, 'cond.txt', b'v2', inm, replace='1').status_code == 412

    # An existing directory counts as taken.
    assert _upload(url, 'dir1', b'x', inm).status_code == 412

    # relative_path: first upload creates it, the repeat is 412.
    assert _upload(url, 'rel.txt', b'x', inm, relative_path='newsub').status_code == 200
    assert _upload(url, 'rel.txt', b'x', inm, relative_path='newsub').status_code == 412

    # Without the header nothing changes: replace=0 still creates "cond (1).txt".
    r = _upload(url, 'cond.txt', b'v3')
    assert r.status_code == 200
    assert r.json()[0]['name'] == 'cond (1).txt'

    # Unsupported conditions are rejected, not ignored.
    assert _upload(url, 'other.txt', b'x', {'If-Match': '*'}).status_code == 400
    assert _upload(url, 'other.txt', b'x', {'If-None-Match': '"abc"'}).status_code == 400
    assert _upload(url, 'other.txt', b'x', {'If-Match': '*', 'If-None-Match': '*'}).status_code == 400

    update_token = api.get_fileserver_access_token(repo.id, obj_id, 'update', USER, False)
    m = MultipartEncoder(fields={'target_file': '/cond.txt', 'file': ('cond.txt', b'v4', 'text/plain')})
    r = requests.post('http://127.0.0.1:8082/update-api/' + update_token,
                      headers={'Content-Type': m.content_type, 'If-None-Match': '*'}, data=m)
    assert r.status_code == 400


def _upload_url(repo, token_type='upload', endpoint='upload-api'):
    token = api.get_fileserver_access_token(repo.id, '{"parent_dir":"/"}', token_type, USER, False)
    return 'http://127.0.0.1:8082/{}/{}'.format(endpoint, token)


def _names(repo):
    return sorted(d.obj_name for d in api.list_dir_by_path(repo.id, '/'))


def _upload_chunk(url, name, part_name, chunk, offset, total):
    # The file is stored under the Content-Disposition name; the multipart
    # part name is whatever the client called the chunk.
    headers = {
        'If-None-Match': '*',
        'Content-Range': 'bytes {}-{}/{}'.format(offset, offset + len(chunk) - 1, total),
        'Content-Disposition': 'attachment; filename="{}"'.format(quote(name)),
    }
    return _upload(url, part_name, chunk, headers)


def test_upload_if_none_match_chunked(repo):
    _require_go_fileserver_preconditions()
    url = _upload_url(repo)
    assert _upload(url, 'blob', b'x').status_code == 200
    assert _upload(url, 'taken name.txt', b'old').status_code == 200

    # A free name is accepted even if the part name is taken.
    r = _upload_chunk(url, 'free.txt', 'blob', b'aaaa', 0, 8)
    assert r.status_code == 200, r.text
    r = _upload_chunk(url, 'free.txt', 'blob', b'bbbb', 4, 8)
    assert r.status_code == 200, r.text
    assert r.json()[0]['name'] == 'free.txt'

    # A taken name is refused on the first chunk even if the part name is free.
    assert _upload_chunk(url, 'taken name.txt', 'chunk0', b'aaaa', 0, 8).status_code == 412

    # A name taken between the first and the last chunk is refused at the end,
    # and the partial upload is discarded.
    assert _upload_chunk(url, 'late.txt', 'blob', b'aaaa', 0, 8).status_code == 200
    assert _upload(url, 'late.txt', b'winner').status_code == 200
    winner_id = api.get_dirent_by_path(repo.id, '/late.txt').obj_id
    assert _upload_chunk(url, 'late.txt', 'blob', b'bbbb', 4, 8).status_code == 412
    assert api.get_dirent_by_path(repo.id, '/late.txt').obj_id == winner_id
    assert api.get_upload_tmp_file_offset(repo.id, '/late.txt') == 0
    assert 'late (1).txt' not in _names(repo)


def _upload_all_at_once(url, uploads):
    barrier = threading.Barrier(len(uploads))

    def run(upload):
        name, content = upload
        barrier.wait()
        return _upload(url, name, content, {'If-None-Match': '*'})

    with ThreadPoolExecutor(max_workers=len(uploads)) as pool:
        return list(pool.map(run, uploads))


def test_upload_if_none_match_race(repo):
    _require_go_fileserver_preconditions()
    url = _upload_url(repo)

    # Many writers, one name: exactly one is created, the others get 412.
    for i in range(5):
        name = 'race{}.txt'.format(i)
        responses = _upload_all_at_once(url, [(name, os.urandom(4096)) for _ in range(8)])
        assert sorted(r.status_code for r in responses) == [200] + [412] * 7
        winner = next(r for r in responses if r.status_code == 200).json()[0]
        assert winner['name'] == name
        assert api.get_dirent_by_path(repo.id, '/' + name).obj_id == winner['id']
    assert not [n for n in _names(repo) if '(' in n]

    # Distinct names: losing the branch update is not a failed precondition.
    names = ['distinct{}.txt'.format(i) for i in range(6)]
    responses = _upload_all_at_once(url, [(n, os.urandom(4096)) for n in names])
    assert [r.status_code for r in responses] == [200] * 6
    assert [r.json()[0]['name'] for r in responses] == names
    assert set(names) <= set(_names(repo))


@pytest.mark.parametrize('token_type,endpoint', [
    ('upload', 'upload-aj'),
    ('upload-link', 'upload-api'),
    ('upload-link', 'upload-aj'),
])
def test_upload_if_none_match_other_endpoints(repo, token_type, endpoint):
    _require_go_fileserver_preconditions()
    url = _upload_url(repo, token_type, endpoint)
    inm = {'If-None-Match': '*'}
    assert _upload(url, 'cond.txt', b'v1', inm).status_code == 200
    assert _upload(url, 'cond.txt', b'v2', inm).status_code == 412
    assert 'cond (1).txt' not in _names(repo)


def test_upload_if_none_match_block_upload_rejected(repo):
    _require_go_fileserver_preconditions()
    url = _upload_url(repo, endpoint='upload-blks-api')
    form = {'parent_dir': '/', 'file_name': 'blk.txt', 'file_size': '0', 'blockids': '[]'}
    m = MultipartEncoder(fields=form)
    r = requests.post(url, params={'commitonly': '1'}, data=m,
                      headers={'Content-Type': m.content_type, 'If-None-Match': '*'})
    assert r.status_code == 400
    assert 'blk.txt' not in _names(repo)
