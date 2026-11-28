import React from 'react';
import { renderHook, screen } from '@testing-library/react';
import { PermissionMode } from 'generated-sources';
import { UserInfoRolesAccessProvider } from 'components/contexts/UserInfoRolesAccessContext';
import { useGetUserInfo } from 'lib/hooks/api/roles';
import { useUserInfo } from 'lib/hooks/useUserInfo';
import { render } from 'lib/testHelpers';

jest.mock('lib/hooks/api/roles', () => ({
  useGetUserInfo: jest.fn(),
}));

const renderUserInfo = () =>
  renderHook(() => useUserInfo(), { wrapper: UserInfoRolesAccessProvider })
    .result.current;

describe('UserInfoRolesAccessContext', () => {
  it('exposes the permission mode of the user', () => {
    (useGetUserInfo as jest.Mock).mockReturnValue({
      data: {
        rbacEnabled: true,
        permissionMode: PermissionMode.EVALUATE,
        userInfo: { username: 'bob', permissions: [] },
      },
    });

    expect(renderUserInfo()).toMatchObject({
      username: 'bob',
      rbacFlag: true,
      permissionMode: PermissionMode.EVALUATE,
    });
  });

  it('has no permission mode when the server sends none', () => {
    (useGetUserInfo as jest.Mock).mockReturnValue({
      data: { rbacEnabled: true, permissionMode: null },
    });

    expect(renderUserInfo().permissionMode).toBeUndefined();
  });

  it('takes the permission mode from the test render options', () => {
    const PermissionModeView: React.FC = () => {
      const { permissionMode } = useUserInfo();
      return <span>{permissionMode}</span>;
    };

    render(<PermissionModeView />, {
      userInfo: { rbacFlag: true, permissionMode: PermissionMode.EVALUATE },
    });

    expect(screen.getByText(PermissionMode.EVALUATE)).toBeInTheDocument();
  });
});
