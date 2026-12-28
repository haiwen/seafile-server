"""Apply fork-specific changes to the bundled Seahub 13.0.32."""
from pathlib import Path
import re
import sys


def patch_history(source):
    # Both history APIs resolve the same three fields for each revision.
    # Keep the cache on the request, never across users or requests.
    for name, arg in [('get_new_file_history_info', 'ent'), ('get_file_history_info', 'commit')]:
        signature = f'def {name}({arg}):'
        call = f'{name}({arg})'
        if source.count(signature) != 1 or source.count(call) != 2:
            raise ValueError(f'Unexpected Seahub history helper: {name}')
        source = source.replace(signature, f'def {name}({arg}, creators=None):')
        source = source.replace(call, f'{name}({arg}, creators)')
    old = """    url, is_default, date_uploaded = api_avatar_url(creator_name)

    info['creator_avatar_url'] = url
    info['creator_email'] = creator_name
    info['creator_name'] = email2nickname(creator_name)
    info['creator_contact_email'] = email2contact_email(creator_name)"""
    new = """    if creators is None:
        creators = {}
    if creator_name not in creators:
        creators[creator_name] = (api_avatar_url(creator_name)[0],
                                  email2nickname(creator_name),
                                  email2contact_email(creator_name))
    info['creator_email'] = creator_name
    info['creator_avatar_url'], info['creator_name'], info['creator_contact_email'] = creators[creator_name]"""
    if source.count(old) != 2 or source.count('        # argument check\n') != 2:
        raise ValueError('Unexpected Seahub history view')
    return source.replace(old, new).replace('        # argument check\n', '        creators = {}\n')


def patch_admin(source):
    # The row that makes someone a library admin can outlive the share.
    # Trust it only while the share exists, and drop it when sharing again.
    for old, new in [
        ("""        user_share_permission = ExtraSharePermission.objects. \\
            get_user_permission(repo_id, username)
""", """        is_org = not seafile_api.get_repo_owner(repo_id)
        user_share_permission = check_user_share_in_permission(repo_id, username, is_org)
"""),
        ("            if is_group_admin(group_id, username):\n                return True\n    except",
         "            if is_group_admin(group_id, username) and \\\n"
         "                    check_group_share_in_permission(repo_id, group_id, is_org) == PERMISSION_ADMIN:\n"
         "                return True\n    except"),
        ("""    if path == '/' and extra_share_permission == PERMISSION_ADMIN:
        ExtraSharePermission.objects.create_share_permission(""",
         """    if path == '/':
        ExtraSharePermission.objects.update_share_permission("""),
        ("""    if path == '/' and extra_share_permission == PERMISSION_ADMIN:
        ExtraGroupsSharePermission.objects.create_share_permission(""",
         """    if path == '/':
        ExtraGroupsSharePermission.objects.update_share_permission("""),
    ]:
        if source.count(old) != 1:
            raise ValueError('Unexpected Seahub share helper')
        source = source.replace(old, new)
    return source


def patch_unshare(source):
    # The owner's page did not remove that row.
    for pattern, model in [
        (r'( +)seafile_api\.remove_share\(([\w.]+), \w+, (\w+)\)\n', 'ExtraSharePermission'),
        (r'( +)seafile_api\.unset_group_repo\(([\w.]+), (\w+), \w+\)\n', 'ExtraGroupsSharePermission'),
    ]:
        source, count = re.subn(pattern, lambda m: (
            f'{m[0]}{m[1]}{model}.objects.delete_share_permission({m[2]}, {m[3]})\n'), source)
        if count != 1:
            raise ValueError('Unexpected Seahub unshare view')
    return source


def patch_link_access(source):
    # The file server asks here before it sends the file of a link. Viewers
    # of the listed types read the file from that address; others need no access.
    old = """        repo_id = share_obj.repo_id
        repo = seafile_api.get_repo(repo_id)
"""
    if source.count(old) != 1:
        raise ValueError('Unexpected Seahub link check')
    return source.replace(old, """        if share_obj.s_type == 'f' and not share_obj.get_permissions()['can_download'] and \\
                get_file_type_and_ext(share_obj.get_obj_name())[0] not in FILE_TYPE_FOR_NEW_FILE_LINK:
            error_msg = 'Permission denied.'
            return api_error(status.HTTP_403_FORBIDDEN, error_msg)

""" + old)


def patch_comments(source):
    # These views only asked for access to the library in the address, so a member
    # of any library could read and change the comments of every file.
    old = 'permission_classes = (IsAuthenticated, IsRepoAccessible)'
    view = 'class FileCommentsView(APIView):'
    if source.count(old) != 4 or source.count(view) != 1:
        raise ValueError('Unexpected Seahub comment views')
    return source.replace(old, 'permission_classes = (IsAuthenticated, IsFileOfRepo)').replace(view, '''class IsFileOfRepo(IsRepoAccessible):
    def has_permission(self, request, view, obj=None):
        if not super().has_permission(request, view, obj):
            return False
        file = FileUUIDMap.objects.get_fileuuidmap_by_uuid(view.kwargs['file_uuid'])
        # A shared folder is a library of its own, but its files are filed under the original one.
        repo_id, folder = FileUUIDMap.get_origin_repo_id_and_parent_path(view.kwargs['repo_id'], '/')
        return file is None or (file.repo_id == repo_id and
                                (file.parent_path.rstrip('/') + '/').startswith(folder.rstrip('/') + '/'))


''' + view).replace('from seahub.views import check_folder_permission\n',
                     'from seahub.views import check_folder_permission\nfrom seahub.tags.models import FileUUIDMap\n')


def patch_file_detail(source):
    # The star belongs to the caller, even when several users share a library.
    old = 'starred_files = UserStarredFiles.objects.filter(repo_id=repo_id,'
    if source.count(old) != 1:
        raise ValueError('Unexpected Seahub file detail view')
    return source.replace(old, old + ' email=request.user.username,')


def patch_thumbnails(source):
    # Previews of a link checked neither whom it is for nor, when created, its password.
    for old, new in [
        ('from seahub.share.models import FileShare, check_share_link_common',
         'from seahub.share.models import FileShare, check_share_link_common, \\\n    check_share_link_access_by_scope'),
        ("""    password_check_passed, err_msg = check_share_link_common(request, fileshare)
""", """    if not check_share_link_access_by_scope(request, fileshare):
        return HttpResponse()

    password_check_passed, err_msg = check_share_link_common(request, fileshare)
"""),
        ("""        err_msg = _("Invalid token.")
        return HttpResponse(json.dumps({"error": err_msg}), status=400,
                            content_type=content_type)
""", """        err_msg = _("Invalid token.")
        return HttpResponse(json.dumps({"error": err_msg}), status=400,
                            content_type=content_type)

    if not check_share_link_access_by_scope(request, fileshare) or \\
            not check_share_link_common(request, fileshare)[0]:
        err_msg = _("Permission denied.")
        return HttpResponse(json.dumps({"error": err_msg}), status=403,
                            content_type=content_type)
"""),
    ]:
        if source.count(old) != 1:
            raise ValueError('Unexpected Seahub thumbnail views')
        source = source.replace(old, new)
    return source


def patch_settings(source):
    # After seahub_settings.py is loaded, so its own list is kept.
    old = "\nif SEAFILE_SERVER_PROTOCOL and SEAFILE_SERVER_HOSTNAME:\n"
    if source.count(old) != 1:
        raise ValueError('Unexpected Seahub settings')
    return source.replace(old, """
CSRF_TRUSTED_ORIGINS = [*globals().get('CSRF_TRUSTED_ORIGINS', []), *(
    origin.strip() for origin in os.environ.get('CSRF_TRUSTED_ORIGINS', '').split(',') if origin.strip())]
""" + old)


if __name__ == '__main__':
    root = Path(sys.argv[1])
    for name, patch in [('api2/endpoints/file_history.py', patch_history), ('share/utils.py', patch_admin),
                        ('api2/endpoints/shared_repos.py', patch_unshare),
                        ('api2/endpoints/internal_api.py', patch_link_access),
                        ('api2/endpoints/file_comments.py', patch_comments),
                        ('api2/views.py', patch_file_detail), ('thumbnail/views.py', patch_thumbnails),
                        ('settings.py', patch_settings)]:
        path = root / name
        patched = patch(path.read_text())
        compile(patched, str(path), 'exec')
        path.write_text(patched)
