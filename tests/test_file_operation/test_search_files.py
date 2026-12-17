import pytest
import os
import time
from tests.config import USER
from seaserv import seafile_api as api

file_name = 'test.txt'
file_content = 'test file content'
file_path = os.getcwd() + '/' + file_name
dir_name = "test_dir"

def create_the_file ():
    with open(file_path, 'w') as fp:
        fp.write(file_content)

def test_file_operation():
    t_repo_version = 1
    t_repo_id1 = api.create_repo('test_file_operation1', '', USER, passwd = None)

    create_the_file()

    assert api.post_file(t_repo_id1, file_path, '/', file_name, USER) == 0
    assert api.post_dir(t_repo_id1, '/', dir_name, USER) == 0

    #test search files
    file_list = api.search_files (t_repo_id1, "test")
    assert len(file_list) == 2
    assert file_list[0].path == "/test.txt"
    assert file_list[0].is_dir == False
    assert file_list[1].path == "/test_dir"
    assert file_list[1].is_dir == True

    file_list = api.search_files (t_repo_id1, "dir")
    assert len(file_list) == 1
    assert file_list[0].path == "/test_dir"
    assert file_list[0].is_dir == True

    file_list = api.search_files (t_repo_id1, "DiR")
    assert len(file_list) == 1
    assert file_list[0].path == "/test_dir"
    assert file_list[0].is_dir == True

    api.remove_repo(t_repo_id1)


def test_search_files_utf8_case_insensitive(repo):
    assert api.post_empty_file(repo.id, '/', 'plače.txt', USER) == 0
    assert api.post_dir(repo.id, '/', 'PLAČE_dir', USER) == 0
    assert api.post_empty_file(repo.id, '/', 'Übersicht_äö.txt', USER) == 0
    assert api.post_empty_file(repo.id, '/', '项目报告.txt', USER) == 0
    assert api.post_dir(repo.id, '/', '测试目录', USER) == 0
    assert api.post_empty_file(repo.id, '/测试目录', '中文文档Report.txt', USER) == 0
    assert api.post_empty_file(repo.id, '/dir1', 'привет.txt', USER) == 0
    assert api.post_empty_file(repo.id, '/dir1', 'Straße.txt', USER) == 0

    for query in ('PLAČE', 'plače', 'č', 'Č'):
        results = {item.path: item.is_dir for item in api.search_files(repo.id, query)}
        assert results == {'/plače.txt': False, '/PLAČE_dir': True}

    assert [item.path for item in api.search_files(repo.id, 'übersicht_ÄÖ')] == ['/Übersicht_äö.txt']
    assert [item.path for item in api.search_files(repo.id, '报告')] == ['/项目报告.txt']
    results = {item.path: item.is_dir for item in api.search_files(repo.id, '测试目录')}
    assert results == {'/测试目录': True}
    assert [item.path for item in api.search_files(repo.id, '中文文档report')] == ['/测试目录/中文文档Report.txt']
    assert [item.path for item in api.search_files_by_path(repo.id, '/测试目录', '文档REPORT')] == ['/测试目录/中文文档Report.txt']
    assert not api.search_files(repo.id, '不存在的中文')
    assert [item.path for item in api.search_files(repo.id, 'ПРИВЕТ')] == ['/dir1/привет.txt']
    assert [item.path for item in api.search_files_by_path(repo.id, '/dir1', 'ПРИВЕТ')] == ['/dir1/привет.txt']
    assert [item.path for item in api.search_files(repo.id, 'STRASSE')] == ['/dir1/Straße.txt']
    assert [item.path for item in api.search_files(repo.id, 'ß')] == ['/dir1/Straße.txt']
    assert not api.search_files(repo.id, 'плаче')
