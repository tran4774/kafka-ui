import React, {
  type FC,
  type PropsWithChildren,
  Suspense,
  useEffect,
  useRef,
} from 'react';
import { matchPath, useLocation, useNavigate } from 'react-router-dom';
import NavBar from 'components/NavBar/NavBar';
import * as S from 'components/PageContainer/PageContainer.styled';
import Nav from 'components/Nav/Nav';
import useBoolean from 'lib/hooks/useBoolean';
import { clusterNewConfigPath, getNonExactPath } from 'lib/paths';
import { GlobalSettingsContext } from 'components/contexts/GlobalSettingsContext';
import { useClusters } from 'lib/hooks/api/clusters';
import { useApplicationConfigPermission } from 'lib/hooks/useApplicationConfigPermission';
import { useScreenSize } from 'lib/hooks/useScreenSize';
import PageLoader from 'components/common/PageLoader/PageLoader';

const PageContainer: FC<PropsWithChildren> = ({ children }) => {
  const { isLarge } = useScreenSize();
  const {
    value: isSidebarVisible,
    toggle,
    setFalse: closeSidebar,
  } = useBoolean(isLarge);
  const clusters = useClusters();
  const appInfo = React.useContext(GlobalSettingsContext);
  const location = useLocation();
  const navigate = useNavigate();

  useEffect(() => {
    if (!isLarge) closeSidebar();
  }, [location.key, isLarge]);

  const hasApplicationPermissions = useApplicationConfigPermission({
    enabled: appInfo.hasDynamicConfig,
  });

  // without clusters the new cluster config page opens, once only
  const redirectedToNewConfig = useRef(false);

  useEffect(() => {
    if (redirectedToNewConfig.current) return;
    if (!appInfo.hasDynamicConfig) return;
    if (clusters?.data?.length !== 0) return;
    // in EVALUATE mode the decision arrives after the clusters
    if (!hasApplicationPermissions) return;
    redirectedToNewConfig.current = true;
    if (matchPath(getNonExactPath(clusterNewConfigPath), location.pathname)) {
      return;
    }
    navigate(clusterNewConfigPath);
  }, [clusters?.data, appInfo.hasDynamicConfig, hasApplicationPermissions]);

  return (
    <>
      <NavBar onBurgerClick={toggle} />
      <S.Container $isSidebarVisible={isSidebarVisible}>
        <S.Sidebar aria-label="Sidebar" $visible={isSidebarVisible}>
          <Nav />
        </S.Sidebar>
        <S.Overlay
          $visible={isSidebarVisible}
          onClick={closeSidebar}
          onKeyDown={closeSidebar}
          tabIndex={-1}
          aria-hidden="true"
          aria-label="Overlay"
        />
        <Suspense fallback={<PageLoader fullSize />}>{children}</Suspense>
      </S.Container>
    </>
  );
};

export default PageContainer;
